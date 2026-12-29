"""Modern Traditional Chinese GUI with Windows Taskbar, System Tray, and Mini Overlay."""

from __future__ import annotations

import os
import math
import queue
import sys
import threading
from win_handles import kernel32
import tkinter as tk
from tkinter import filedialog, messagebox
from typing import Callable, Dict, List, Optional

import customtkinter as ctk
import pystray

from app_icon import create_app_image, ensure_ico_file
from config_store import AppRule, ConfigStore, get_app_data_dir, normalize_app_key
from deskband_manager import (
    DeskBandIpcPoller,
    clear_telemetry,
    is_deskband_registered,
    is_explorer_holding_stale_deskband,
    publish_telemetry,
    register_deskband,
    restart_explorer_shell,
    unregister_deskband,
)
from limiter_engine import (
    AppTrafficSnapshot,
    NetworkLimiterEngine,
    format_bytes,
    format_speed,
)
from process_scanner import RunningAppInfo, list_running_applications

FONT_FAMILY = "Microsoft JhengHei UI"


def _update_label(widget, **options):
    if getattr(widget, "_last_metrics", None) != options:
        widget.configure(**options)
        widget._last_metrics = options


def format_limit_badge(kbps: float) -> str:
    if kbps <= 0:
        return "不限速"
    if kbps >= 1024.0 and kbps % 1024.0 == 0:
        return f"{int(kbps // 1024)} MB/s"
    if kbps >= 1024.0:
        return f"{kbps / 1024.0:.2f} MB/s"
    if kbps == int(kbps):
        return f"{int(kbps)} KB/s"
    return f"{kbps:.1f} KB/s"


class MiniOverlayWindow(ctk.CTkToplevel):
    """Compact always-on-top floating speed bar docked near the Windows Taskbar."""

    def __init__(self, master: "AppNetLimiterGUI", on_restore: Callable[[], None], on_hide: Callable[[], None]) -> None:
        super().__init__(master)
        self._on_restore = on_restore
        self._on_hide = on_hide
        self._drag_x = 0
        self._drag_y = 0

        self.overrideredirect(True)
        self.attributes("-topmost", True)
        try:
            self.attributes("-alpha", 0.93)
        except Exception:
            pass

        self.configure(fg_color="#0F172A")

        # Position near bottom-right above Windows taskbar
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        w, h = 330, 40
        x = max(20, sw - w - 28)
        y = max(20, sh - h - 62)
        self.geometry(f"{w}x{h}+{x}+{y}")

        container = ctk.CTkFrame(
            self,
            fg_color="#0F172A",
            border_width=1,
            border_color="#334155",
            corner_radius=8,
        )
        container.pack(fill="both", expand=True, padx=1, pady=1)

        self.dot_label = ctk.CTkLabel(
            container,
            text="●",
            font=ctk.CTkFont(family=FONT_FAMILY, size=13, weight="bold"),
            text_color="#10B981",
            width=18,
        )
        self.dot_label.pack(side="left", padx=(8, 2))

        self.speed_label = ctk.CTkLabel(
            container,
            text="↑ 上傳 0.0 KB/s   ↓ 下載 0.0 KB/s",
            font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"),
            text_color="#F8FAFC",
            anchor="w",
        )
        self.speed_label.pack(side="left", fill="x", expand=True, padx=4)

        open_btn = ctk.CTkButton(
            container,
            text="主視窗",
            width=52,
            height=24,
            corner_radius=5,
            fg_color="#1E293B",
            hover_color="#334155",
            font=ctk.CTkFont(family=FONT_FAMILY, size=11),
            command=self._on_restore,
        )
        open_btn.pack(side="right", padx=(2, 2))

        close_btn = ctk.CTkButton(
            container,
            text="×",
            width=24,
            height=24,
            corner_radius=5,
            fg_color="transparent",
            hover_color="#EF4444",
            text_color="#94A3B8",
            font=ctk.CTkFont(family=FONT_FAMILY, size=14, weight="bold"),
            command=self._on_hide,
        )
        close_btn.pack(side="right", padx=(2, 4))

        for widget in (container, self.dot_label, self.speed_label):
            widget.bind("<ButtonPress-1>", self._start_move)
            widget.bind("<B1-Motion>", self._do_move)
            widget.bind("<Double-Button-1>", lambda _e: self._on_restore())

    def _start_move(self, event) -> None:
        self._drag_x = event.x
        self._drag_y = event.y

    def _do_move(self, event) -> None:
        x = self.winfo_x() + (event.x - self._drag_x)
        y = self.winfo_y() + (event.y - self._drag_y)
        self.geometry(f"+{x}+{y}")

    def update_metrics(self, dl_bps: float, ul_bps: float, active_count: int, state: str) -> None:
        has_traffic = (dl_bps > 512.0 or ul_bps > 512.0)
        dot_color = "#10B981" if has_traffic else ("#F59E0B" if state == "paused" else "#38BDF8")
        _update_label(self.dot_label, text_color=dot_color)
        _update_label(self.speed_label,
            text=f"↑ 上傳 {format_speed(ul_bps)}   ↓ 下載 {format_speed(dl_bps)}"
        )


class RuleEditorDialog(ctk.CTkToplevel):
    """Modal dialog to pick a running application (or .exe) and configure download/upload limits."""

    def __init__(
        self,
        master: "AppNetLimiterGUI",
        on_save: Callable[[AppRule], None],
        existing_rule: Optional[AppRule] = None,
        prefill_app: Optional[RunningAppInfo] = None,
    ) -> None:
        super().__init__(master)
        self._on_save = on_save
        self._existing = existing_rule
        self._running_apps: List[RunningAppInfo] = []

        self.title("編輯應用網路限速規則" if existing_rule else "新增指定應用網路限速")
        self.geometry("650x710" if existing_rule is None and prefill_app is None else "600x520")
        self.minsize(580, 490)
        self.configure(fg_color="#0F172A")
        self.transient(master)

        main = ctk.CTkFrame(self, fg_color="transparent")
        main.pack(fill="both", expand=True, padx=18, pady=16)

        # Section 1: Target Application Selection
        target_card = ctk.CTkFrame(main, fg_color="#1E293B", corner_radius=10)
        target_card.pack(fill="x", pady=(0, 12))

        header_row = ctk.CTkFrame(target_card, fg_color="transparent")
        header_row.pack(fill="x", padx=14, pady=(10, 6))
        ctk.CTkLabel(
            header_row,
            text="🎯 目標應用程式",
            font=ctk.CTkFont(family=FONT_FAMILY, size=14, weight="bold"),
            text_color="#F8FAFC",
        ).pack(side="left")

        browse_btn = ctk.CTkButton(
            header_row,
            text="📂 瀏覽選擇 .exe 檔案",
            height=28,
            width=145,
            fg_color="#334155",
            hover_color="#475569",
            font=ctk.CTkFont(family=FONT_FAMILY, size=12),
            command=self._browse_exe,
        )
        browse_btn.pack(side="right")

        entry_row = ctk.CTkFrame(target_card, fg_color="transparent")
        entry_row.pack(fill="x", padx=14, pady=(0, 10))
        ctk.CTkLabel(
            entry_row,
            text="執行檔名稱：",
            font=ctk.CTkFont(family=FONT_FAMILY, size=12),
            text_color="#CBD5E1",
        ).pack(side="left")

        self.app_entry = ctk.CTkEntry(
            entry_row,
            placeholder_text="例如 chrome.exe、steam.exe、discord.exe",
            font=ctk.CTkFont(family=FONT_FAMILY, size=13),
            height=32,
        )
        self.app_entry.pack(side="left", fill="x", expand=True, padx=(6, 0))

        self._selected_exe_path = ""

        # Running app picker table (shown when adding a new rule without prefill)
        if existing_rule is None and prefill_app is None:
            filter_row = ctk.CTkFrame(target_card, fg_color="transparent")
            filter_row.pack(fill="x", padx=14, pady=(0, 6))

            self.search_var = tk.StringVar()
            self._search_after = None
            self.search_var.trace_add("write", self._schedule_search)
            search_entry = ctk.CTkEntry(
                filter_row,
                textvariable=self.search_var,
                placeholder_text="🔍 搜尋執行中的應用程式...",
                height=30,
                font=ctk.CTkFont(family=FONT_FAMILY, size=12),
            )
            search_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

            self.show_sys_var = tk.BooleanVar(value=False)
            sys_chk = ctk.CTkCheckBox(
                filter_row,
                text="包含系統程序",
                variable=self.show_sys_var,
                font=ctk.CTkFont(family=FONT_FAMILY, size=11),
                checkbox_width=18,
                checkbox_height=18,
                command=self._reload_running_apps,
            )
            sys_chk.pack(side="right")

            self.app_list_frame = ctk.CTkScrollableFrame(
                target_card,
                height=165,
                fg_color="#0F172A",
                corner_radius=8,
            )
            self.app_list_frame.pack(fill="both", expand=True, padx=14, pady=(0, 12))
            self._reload_running_apps()

        # Section 2: Download & Upload Speed Limits
        limits_card = ctk.CTkFrame(main, fg_color="#1E293B", corner_radius=10)
        limits_card.pack(fill="x", pady=(0, 12))

        ctk.CTkLabel(
            limits_card,
            text="⚡ 頻寬限速設定（輸入 0 或留空代表不限速）",
            font=ctk.CTkFont(family=FONT_FAMILY, size=14, weight="bold"),
            text_color="#F8FAFC",
        ).pack(anchor="w", padx=14, pady=(10, 8))

        # Download row
        dl_row = ctk.CTkFrame(limits_card, fg_color="transparent")
        dl_row.pack(fill="x", padx=14, pady=(0, 4))
        ctk.CTkLabel(
            dl_row,
            text="↓ 下載上限：",
            font=ctk.CTkFont(family=FONT_FAMILY, size=13, weight="bold"),
            text_color="#38BDF8",
            width=92,
            anchor="w",
        ).pack(side="left")

        self.dl_entry = ctk.CTkEntry(
            dl_row,
            placeholder_text="0 (不限速)",
            width=120,
            height=32,
            font=ctk.CTkFont(family=FONT_FAMILY, size=13),
        )
        self.dl_entry.pack(side="left", padx=(0, 6))

        self.dl_unit = ctk.CTkOptionMenu(
            dl_row,
            values=["KB/s", "MB/s"],
            width=82,
            height=32,
            font=ctk.CTkFont(family=FONT_FAMILY, size=12),
        )
        self.dl_unit.pack(side="left", padx=(0, 8))

        dl_presets = ctk.CTkFrame(limits_card, fg_color="transparent")
        dl_presets.pack(fill="x", padx=14, pady=(0, 10))
        ctk.CTkLabel(dl_presets, text="快速套用：", font=ctk.CTkFont(family=FONT_FAMILY, size=11), text_color="#94A3B8").pack(
            side="left", padx=(0, 4)
        )
        for label, val, unit in [
            ("不限速", "0", "KB/s"),
            ("100 KB/s", "100", "KB/s"),
            ("500 KB/s", "500", "KB/s"),
            ("1 MB/s", "1", "MB/s"),
            ("5 MB/s", "5", "MB/s"),
            ("10 MB/s", "10", "MB/s"),
        ]:
            ctk.CTkButton(
                dl_presets,
                text=label,
                width=64,
                height=24,
                corner_radius=6,
                fg_color="#0F172A",
                hover_color="#334155",
                font=ctk.CTkFont(family=FONT_FAMILY, size=11),
                command=lambda v=val, u=unit: self._set_speed_field(self.dl_entry, self.dl_unit, v, u),
            ).pack(side="left", padx=2)

        # Upload row
        ul_row = ctk.CTkFrame(limits_card, fg_color="transparent")
        ul_row.pack(fill="x", padx=14, pady=(0, 4))
        ctk.CTkLabel(
            ul_row,
            text="↑ 上傳上限：",
            font=ctk.CTkFont(family=FONT_FAMILY, size=13, weight="bold"),
            text_color="#A78BFA",
            width=92,
            anchor="w",
        ).pack(side="left")

        self.ul_entry = ctk.CTkEntry(
            ul_row,
            placeholder_text="0 (不限速)",
            width=120,
            height=32,
            font=ctk.CTkFont(family=FONT_FAMILY, size=13),
        )
        self.ul_entry.pack(side="left", padx=(0, 6))

        self.ul_unit = ctk.CTkOptionMenu(
            ul_row,
            values=["KB/s", "MB/s"],
            width=82,
            height=32,
            font=ctk.CTkFont(family=FONT_FAMILY, size=12),
        )
        self.ul_unit.pack(side="left", padx=(0, 8))

        ul_presets = ctk.CTkFrame(limits_card, fg_color="transparent")
        ul_presets.pack(fill="x", padx=14, pady=(0, 10))
        ctk.CTkLabel(ul_presets, text="快速套用：", font=ctk.CTkFont(family=FONT_FAMILY, size=11), text_color="#94A3B8").pack(
            side="left", padx=(0, 4)
        )
        for label, val, unit in [
            ("不限速", "0", "KB/s"),
            ("50 KB/s", "50", "KB/s"),
            ("200 KB/s", "200", "KB/s"),
            ("500 KB/s", "500", "KB/s"),
            ("1 MB/s", "1", "MB/s"),
            ("5 MB/s", "5", "MB/s"),
        ]:
            ctk.CTkButton(
                ul_presets,
                text=label,
                width=64,
                height=24,
                corner_radius=6,
                fg_color="#0F172A",
                hover_color="#334155",
                font=ctk.CTkFont(family=FONT_FAMILY, size=11),
                command=lambda v=val, u=unit: self._set_speed_field(self.ul_entry, self.ul_unit, v, u),
            ).pack(side="left", padx=2)

        self.path_var = tk.BooleanVar(value=bool(existing_rule and existing_rule.match_full_path))
        ctk.CTkCheckBox(
            limits_card, variable=self.path_var,
            text="僅比對完整路徑（請選取執行檔，路徑未知時不套用）",
        ).pack(anchor="w", padx=14, pady=6)

        # Block all option
        self.block_var = tk.BooleanVar(value=False)
        block_chk = ctk.CTkCheckBox(
            limits_card,
            text="🚫 完全封鎖（僅限 TCP/UDP 外部連線，不含 ICMP 與本機 loopback）",
            variable=self.block_var,
            font=ctk.CTkFont(family=FONT_FAMILY, size=12),
            text_color="#FCA5A5",
            checkbox_width=18,
            checkbox_height=18,
        )
        block_chk.pack(anchor="w", padx=14, pady=(2, 12))

        # Action buttons
        btn_row = ctk.CTkFrame(main, fg_color="transparent")
        btn_row.pack(fill="x", pady=(4, 0))

        ctk.CTkButton(
            btn_row,
            text="取消",
            width=100,
            height=36,
            fg_color="#334155",
            hover_color="#475569",
            font=ctk.CTkFont(family=FONT_FAMILY, size=13),
            command=self.destroy,
        ).pack(side="right", padx=(8, 0))

        ctk.CTkButton(
            btn_row,
            text="✔ 儲存並套用限速",
            width=155,
            height=36,
            fg_color="#10B981",
            hover_color="#059669",
            text_color="#052E16",
            font=ctk.CTkFont(family=FONT_FAMILY, size=13, weight="bold"),
            command=self._submit,
        ).pack(side="right")

        # Populate initial values
        if existing_rule is not None:
            self.app_entry.insert(0, existing_rule.app_key)
            self.app_entry.configure(state="disabled")
            self._selected_exe_path = existing_rule.exe_path
            self._populate_kbps(self.dl_entry, self.dl_unit, existing_rule.dl_limit_kbps)
            self._populate_kbps(self.ul_entry, self.ul_unit, existing_rule.ul_limit_kbps)
            self.block_var.set(existing_rule.block_all)
        elif prefill_app is not None:
            self.app_entry.insert(0, prefill_app.app_key)
            self._selected_exe_path = prefill_app.exe_path
            self._set_speed_field(self.dl_entry, self.dl_unit, "500", "KB/s")
            self._set_speed_field(self.ul_entry, self.ul_unit, "0", "KB/s")
        else:
            self._set_speed_field(self.dl_entry, self.dl_unit, "500", "KB/s")
            self._set_speed_field(self.ul_entry, self.ul_unit, "0", "KB/s")

        self.after(60, self._focus_modal)

    def _focus_modal(self) -> None:
        try:
            self.lift()
            self.focus_force()
            self.grab_set()
        except Exception:
            pass

    @staticmethod
    def _set_speed_field(entry: ctk.CTkEntry, unit_menu: ctk.CTkOptionMenu, val: str, unit: str) -> None:
        entry.delete(0, "end")
        entry.insert(0, val)
        unit_menu.set(unit)

    @classmethod
    def _populate_kbps(cls, entry: ctk.CTkEntry, unit_menu: ctk.CTkOptionMenu, kbps: float) -> None:
        if kbps <= 0:
            cls._set_speed_field(entry, unit_menu, "0", "KB/s")
        elif kbps >= 1024.0 and kbps % 1024.0 == 0:
            cls._set_speed_field(entry, unit_menu, str(int(kbps // 1024)), "MB/s")
        else:
            val_str = str(int(kbps)) if kbps == int(kbps) else f"{kbps:.1f}"
            cls._set_speed_field(entry, unit_menu, val_str, "KB/s")

    def _reload_running_apps(self) -> None:
        include_sys = bool(self.show_sys_var.get())
        self._running_apps = list_running_applications(include_system=include_sys)
        self._render_app_picker()

    def _schedule_search(self, *_):
        if not self.winfo_exists():
            return
        if self._search_after is not None:
            self.after_cancel(self._search_after)
        self._search_after = self.after(120, self._run_search)

    def _run_search(self):
        self._search_after = None
        if self.winfo_exists() and self.app_list_frame.winfo_exists():
            self._render_app_picker()

    def _render_app_picker(self) -> None:
        for child in self.app_list_frame.winfo_children():
            child.destroy()

        query = self.search_var.get().strip().lower()
        filtered = [
            app for app in self._running_apps
            if not query or query in app.app_key or query in app.exe_path.lower()
        ]

        if not filtered:
            ctk.CTkLabel(
                self.app_list_frame,
                text="找不到符合條件的執行中應用程式，可直接輸入名稱或瀏覽 .exe",
                font=ctk.CTkFont(family=FONT_FAMILY, size=12),
                text_color="#64748B",
            ).pack(pady=18)
            return

        for app in filtered[:60]:
            row = ctk.CTkFrame(self.app_list_frame, fg_color="#1E293B", corner_radius=6, height=32)
            row.pack(fill="x", pady=2, padx=2)

            conn_badge = f"🌐 {app.connection_count} 連線" if app.connection_count > 0 else "待機中"
            conn_color = "#38BDF8" if app.connection_count > 0 else "#64748B"

            ctk.CTkLabel(
                row,
                text=app.exe_name,
                font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"),
                text_color="#F1F5F9",
                anchor="w",
            ).pack(side="left", padx=(10, 6), pady=4)

            ctk.CTkLabel(
                row,
                text=f"({app.process_count} 程序 · {conn_badge})",
                font=ctk.CTkFont(family=FONT_FAMILY, size=11),
                text_color=conn_color,
                anchor="w",
            ).pack(side="left", padx=2)

            ctk.CTkButton(
                row,
                text="選取",
                width=54,
                height=24,
                corner_radius=5,
                fg_color="#2563EB",
                hover_color="#1D4ED8",
                font=ctk.CTkFont(family=FONT_FAMILY, size=11),
                command=lambda a=app: self._select_running_app(a),
            ).pack(side="right", padx=6, pady=3)

    def _select_running_app(self, app: RunningAppInfo) -> None:
        self.app_entry.configure(state="normal")
        self.app_entry.delete(0, "end")
        self.app_entry.insert(0, app.app_key)
        self._selected_exe_path = app.exe_path

    def _browse_exe(self) -> None:
        path = filedialog.askopenfilename(
            parent=self,
            title="選擇要限速的應用程式 (.exe)",
            filetypes=[("Windows 執行檔", "*.exe"), ("所有檔案", "*.*")],
        )
        if path:
            self._selected_exe_path = path
            self.app_entry.configure(state="normal")
            self.app_entry.delete(0, "end")
            self.app_entry.insert(0, os.path.basename(path))

    @staticmethod
    def _parse_rate(entry: ctk.CTkEntry, unit_menu: ctk.CTkOptionMenu) -> float:
        raw = entry.get().strip()
        if not raw:
            return 0.0
        val = float(raw)
        if val < 0:
            raise ValueError("限速數值不可為負數")
        if unit_menu.get() == "MB/s":
            val *= 1024.0
        if not math.isfinite(val * 1024):
            raise ValueError("無效限速")
        return val

    def _submit(self) -> None:
        raw_name = self.app_entry.get().strip()
        if not raw_name:
            messagebox.showwarning("請選擇應用", "請輸入或選取要限速的應用程式 (.exe)！", parent=self)
            return

        try:
            dl_kbps = self._parse_rate(self.dl_entry, self.dl_unit)
            ul_kbps = self._parse_rate(self.ul_entry, self.ul_unit)
        except ValueError:
            messagebox.showerror("數值格式錯誤", "請輸入有效的非負數字作為限速上限（0 代表不限速）。", parent=self)
            return

        app_key = normalize_app_key(raw_name)
        original = self._existing.app_key if self._existing else None
        if not app_key:
            messagebox.showwarning("應用程式", "請選取有效的執行檔", parent=self)
            return
        if self.path_var.get() and (not os.path.isabs(self._selected_exe_path)
                                    or normalize_app_key(self._selected_exe_path) != app_key):
            messagebox.showwarning("完整路徑", "請重新選取名稱相符的執行檔", parent=self)
            return
        if original != app_key and self.master.store.get_rule(app_key):
            if not messagebox.askyesno("覆蓋規則", f"確定覆蓋 {app_key} 的規則？", parent=self):
                return
        rule = AppRule(
            app_key=app_key,
            display_name=app_key,
            exe_path=self._selected_exe_path,
            match_full_path=self.path_var.get(),
            dl_limit_kbps=dl_kbps,
            ul_limit_kbps=ul_kbps,
            enabled=True if self._existing is None else self._existing.enabled,
            block_all=bool(self.block_var.get()),
        )
        try:
            self._on_save(rule)
        except OSError as exc:
            messagebox.showerror("規則儲存失敗", str(exc), parent=self)
            return
        self.destroy()


class AppNetLimiterGUI(ctk.CTk):
    """Main application window with Windows Taskbar & System Tray integration."""

    def __init__(
        self,
        store: ConfigStore,
        engine: NetworkLimiterEngine,
        on_request_elevate: Optional[Callable[[], None]] = None,
        wake_event_handle: Optional[int] = None,
    ) -> None:
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        super().__init__()

        self.store = store
        if store.load_warning:
            self.after_idle(lambda: messagebox.showwarning("設定檔警告", store.load_warning, parent=self))
        self._scan_pending = False
        self.engine = engine
        self._on_request_elevate = on_request_elevate
        self._wake_event_handle = wake_event_handle
        self._deskband_poller = DeskBandIpcPoller()
        self._ui_queue: "queue.SimpleQueue[Callable[[], None]]" = queue.SimpleQueue()
        self._quitting = False
        self._reloading_tray = False
        self._tray_icon: Optional[pystray.Icon] = None
        self._last_tray_state = ""
        self._ipc_tick = 0
        self._apps_signature = None
        self._last_title = None
        self._last_tip = None
        self._overlay: Optional[MiniOverlayWindow] = None

        # Incremental widget references for smooth flicker-free updates
        self._rule_row_widgets: Dict[str, dict] = {}
        self._last_rules_signature: Optional[tuple] = None
        self._active_scan_counter = 0
        self._cached_running_apps: List[RunningAppInfo] = []

        self.title("AppNetLimiter 應用網路限速器")
        self.geometry("940x660")
        self.minsize(820, 540)
        self.configure(fg_color="#0B1120")

        # Set Windows Taskbar .ico icon without creating extra files next to single-file .exe
        meipass = getattr(sys, "_MEIPASS", None)
        bundled_ico = os.path.join(meipass, "app_net_limiter.ico") if meipass else ""
        if bundled_ico and os.path.isfile(bundled_ico):
            self._ico_path = bundled_ico
            try:
                self.iconbitmap(self._ico_path)
            except Exception:
                pass
        else:
            self._ico_path = os.path.join(get_app_data_dir(), "app_net_limiter.ico")
            try:
                ensure_ico_file(self._ico_path, state="active")
                self.iconbitmap(self._ico_path)
            except Exception:
                pass

        self.protocol("WM_DELETE_WINDOW", self._on_window_close_button)

        self._build_layout()
        self.status_badge.bind("<Button-1>", lambda _: self.engine.start() if self._compute_engine_state()[0] == "driver_error" else None)
        self._sync_engine_rules()
        self._rebuild_rules_list()
        self._refresh_active_apps_panel()

        if self.store.settings.show_mini_overlay:
            self._set_overlay_visible(True, persist=False)

        self._start_system_tray()

        if self.store.settings.start_minimized:
            self.after(100, self.hide_to_tray)

        # Periodic UI refresh loop (every 500ms) + tray action queue pump (every 100ms)
        self._after_queue = self.after(100, self._drain_ui_queue)
        self._after_refresh = self.after(500, self._periodic_refresh)
        self.after(700, self._prompt_if_stale_deskband)

    def _build_layout(self) -> None:
        # 1. Top Admin Warning Banner (shown only when running without Administrator rights)
        if not self.engine.is_admin:
            banner = ctk.CTkFrame(
                self,
                fg_color="#451A03",
                border_width=1,
                border_color="#D97706",
                corner_radius=8,
            )
            banner.pack(fill="x", padx=16, pady=(12, 0))
            ctk.CTkLabel(
                banner,
                text="⚠ 目前以一般使用者開啟（設定與監控預覽模式）。Windows 封包限速核心需「系統管理員權限」才能實際生效。",
                font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"),
                text_color="#FDE68A",
            ).pack(side="left", padx=12, pady=8)

            if self._on_request_elevate is not None:
                ctk.CTkButton(
                    banner,
                    text="🛡 以系統管理員重新啟動",
                    height=28,
                    fg_color="#F59E0B",
                    hover_color="#D97706",
                    text_color="#1E1B18",
                    font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"),
                    command=self._on_request_elevate,
                ).pack(side="right", padx=12, pady=6)

        # 2. Header Dashboard Bar
        header = ctk.CTkFrame(self, fg_color="#1E293B", corner_radius=12)
        header.pack(fill="x", padx=16, pady=(12, 10))

        left_box = ctk.CTkFrame(header, fg_color="transparent")
        left_box.pack(side="left", padx=16, pady=12)

        title_row = ctk.CTkFrame(left_box, fg_color="transparent")
        title_row.pack(anchor="w")
        ctk.CTkLabel(
            title_row,
            text="⚡ AppNetLimiter 應用網路限速器",
            font=ctk.CTkFont(family=FONT_FAMILY, size=19, weight="bold"),
            text_color="#F8FAFC",
        ).pack(side="left")

        self.status_badge = ctk.CTkLabel(
            left_box,
            text="● 初始化中...",
            font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"),
            text_color="#38BDF8",
        )
        self.status_badge.pack(anchor="w", pady=(3, 0))

        # Live System Speed Summary Cards in center
        metrics_box = ctk.CTkFrame(header, fg_color="#0F172A", corner_radius=10)
        metrics_box.pack(side="left", padx=16, pady=10)

        self.total_dl_label = ctk.CTkLabel(
            metrics_box,
            text="↓ 總下載  0.0 KB/s",
            font=ctk.CTkFont(family=FONT_FAMILY, size=14, weight="bold"),
            text_color="#38BDF8",
            width=155,
            anchor="w",
        )
        self.total_dl_label.pack(side="left", padx=(14, 8), pady=10)

        self.total_ul_label = ctk.CTkLabel(
            metrics_box,
            text="↑ 總上傳  0.0 KB/s",
            font=ctk.CTkFont(family=FONT_FAMILY, size=14, weight="bold"),
            text_color="#A78BFA",
            width=155,
            anchor="w",
        )
        self.total_ul_label.pack(side="left", padx=(8, 14), pady=10)

        # Right Header Controls
        right_box = ctk.CTkFrame(header, fg_color="transparent")
        right_box.pack(side="right", padx=16, pady=10)

        ctk.CTkButton(
            right_box,
            text="➕ 新增指定應用",
            height=36,
            width=136,
            corner_radius=8,
            fg_color="#10B981",
            hover_color="#059669",
            text_color="#052E16",
            font=ctk.CTkFont(family=FONT_FAMILY, size=13, weight="bold"),
            command=lambda: self._open_rule_dialog(),
        ).pack(side="right", padx=(8, 0))

        self.overlay_btn = ctk.CTkButton(
            right_box,
            text="📌 懸浮流量窗",
            height=36,
            width=114,
            corner_radius=8,
            fg_color="#334155",
            hover_color="#475569",
            font=ctk.CTkFont(family=FONT_FAMILY, size=12),
            command=self._toggle_overlay,
        )
        self.overlay_btn.pack(side="right", padx=4)

        self.global_switch_var = tk.BooleanVar(value=self.store.settings.global_enabled)
        self.global_switch = ctk.CTkSwitch(
            right_box,
            text="全域限速",
            variable=self.global_switch_var,
            progress_color="#10B981",
            font=ctk.CTkFont(family=FONT_FAMILY, size=13, weight="bold"),
            command=self._on_toggle_global,
        )
        self.global_switch.pack(side="right", padx=(0, 10))

        # 3. Controlled Rules Section (Primary Area)
        rules_section = ctk.CTkFrame(self, fg_color="#1E293B", corner_radius=12)
        rules_section.pack(fill="both", expand=True, padx=16, pady=(0, 10))

        sec_head = ctk.CTkFrame(rules_section, fg_color="transparent")
        sec_head.pack(fill="x", padx=16, pady=(10, 4))
        ctk.CTkLabel(
            sec_head,
            text="🎛 指定應用限速清單",
            font=ctk.CTkFont(family=FONT_FAMILY, size=15, weight="bold"),
            text_color="#F8FAFC",
        ).pack(side="left")

        ctk.CTkLabel(
            sec_head,
            text="可隨時開關單一應用規則、調整上下載速度上限，或縮至工作列右下角背景執行",
            font=ctk.CTkFont(family=FONT_FAMILY, size=11),
            text_color="#94A3B8",
        ).pack(side="right")

        # Table Column Headers
        col_bar = ctk.CTkFrame(rules_section, fg_color="#0F172A", corner_radius=6, height=28)
        col_bar.pack(fill="x", padx=14, pady=(2, 4))
        for text, width, side, padx in [
            ("啟用", 56, "left", (12, 4)),
            ("應用程式 (.exe)", 200, "left", (6, 6)),
            ("即時下載 / 上傳速度", 215, "left", (6, 6)),
            ("目前限速規則", 200, "left", (6, 6)),
            ("操作", 120, "right", (6, 14)),
        ]:
            ctk.CTkLabel(
                col_bar,
                text=text,
                width=width,
                anchor="w" if side == "left" else "e",
                font=ctk.CTkFont(family=FONT_FAMILY, size=11, weight="bold"),
                text_color="#94A3B8",
            ).pack(side=side, padx=padx, pady=4)

        self.rules_scroll = ctk.CTkScrollableFrame(
            rules_section,
            fg_color="transparent",
            height=210,
        )
        self.rules_scroll.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        # 4. Live Network Active Processes Quick-Add Panel
        live_section = ctk.CTkFrame(self, fg_color="#1E293B", corner_radius=12, height=175)
        live_section.pack(fill="x", padx=16, pady=(0, 8))

        live_head = ctk.CTkFrame(live_section, fg_color="transparent")
        live_head.pack(fill="x", padx=16, pady=(8, 4))
        ctk.CTkLabel(
            live_head,
            text="🌐 執行中的活躍網路應用（點擊「設為限速」即可快速加入控制）",
            font=ctk.CTkFont(family=FONT_FAMILY, size=13, weight="bold"),
            text_color="#E2E8F0",
        ).pack(side="left")

        ctk.CTkButton(
            live_head,
            text="↻ 重新整理清單",
            width=96,
            height=24,
            corner_radius=6,
            fg_color="#334155",
            hover_color="#475569",
            font=ctk.CTkFont(family=FONT_FAMILY, size=11),
            command=self._refresh_active_apps_panel,
        ).pack(side="right")

        self.live_scroll = ctk.CTkScrollableFrame(live_section, fg_color="#0F172A", height=105, corner_radius=8)
        self.live_scroll.pack(fill="x", padx=12, pady=(0, 10))

        # 5. Footer Taskbar & Tray Preferences Bar
        footer = ctk.CTkFrame(self, fg_color="transparent")
        footer.pack(fill="x", padx=18, pady=(0, 10))

        self.close_to_tray_var = tk.BooleanVar(value=self.store.settings.close_to_tray)
        ctk.CTkCheckBox(
            footer,
            text="關閉視窗時縮至工作列右下角系統匣（持續背景限速）",
            variable=self.close_to_tray_var,
            font=ctk.CTkFont(family=FONT_FAMILY, size=12),
            text_color="#94A3B8",
            checkbox_width=18,
            checkbox_height=18,
            command=self._save_footer_settings,
        ).pack(side="left", padx=(0, 18))

        self.taskbar_speed_var = tk.BooleanVar(value=self.store.settings.show_speed_in_taskbar_title)
        ctk.CTkCheckBox(
            footer,
            text="在工作列視窗標題顯示即時上下載網速",
            variable=self.taskbar_speed_var,
            font=ctk.CTkFont(family=FONT_FAMILY, size=12),
            text_color="#94A3B8",
            checkbox_width=18,
            checkbox_height=18,
            command=self._save_footer_settings,
        ).pack(side="left")

        ctk.CTkButton(
            footer,
            text="縮至工作列系統匣",
            width=118,
            height=26,
            corner_radius=6,
            fg_color="#1E293B",
            hover_color="#334155",
            font=ctk.CTkFont(family=FONT_FAMILY, size=11),
            command=self.hide_to_tray,
        ).pack(side="right", padx=(8, 0))

        ctk.CTkButton(
            footer,
            text="📊 工作列網速工具列",
            width=132,
            height=26,
            corner_radius=6,
            fg_color="#1E3A8A",
            hover_color="#2563EB",
            font=ctk.CTkFont(family=FONT_FAMILY, size=11, weight="bold"),
            command=self._show_deskband_dialog,
        ).pack(side="right", padx=(8, 0))

        ctk.CTkButton(
            footer,
            text="完全結束程式",
            width=98,
            height=26,
            corner_radius=6,
            fg_color="#7F1D1D",
            hover_color="#991B1B",
            font=ctk.CTkFont(family=FONT_FAMILY, size=11),
            command=self.quit_application,
        ).pack(side="right")

    # ---------------- Rule & Settings Actions ----------------

    def _save_config_safe(self, action_label: str) -> bool:
        try:
            self.store.save()
            return True
        except OSError as exc:
            hint = "原設定檔讀取異常，已禁止覆寫。" if self.store._save_blocked else ""
            messagebox.showerror(action_label, f"已暫時套用至本次執行，但無法寫入設定檔。{hint}{exc}", parent=self)
            return False

    def _save_footer_settings(self) -> None:
        self.store.settings.close_to_tray = bool(self.close_to_tray_var.get())
        self.store.settings.show_speed_in_taskbar_title = bool(self.taskbar_speed_var.get())
        if not self.store.settings.show_speed_in_taskbar_title:
            self._last_title = None
            self.title("AppNetLimiter 應用網路限速器")
        self._save_config_safe("偏好設定")

    def _on_toggle_global(self) -> None:
        self.store.settings.global_enabled = bool(self.global_switch_var.get())
        self._sync_engine_rules()
        self._save_config_safe("全域限速")
        self._update_tray_menu()

    def _open_rule_dialog(
        self,
        existing_rule: Optional[AppRule] = None,
        prefill_app: Optional[RunningAppInfo] = None,
    ) -> None:
        RuleEditorDialog(
            self,
            on_save=lambda rule: self._handle_rule_saved(rule, existing_rule.app_key if existing_rule else None),
            existing_rule=existing_rule,
            prefill_app=prefill_app,
        )

    def _handle_rule_saved(self, rule: AppRule, original_key=None) -> None:
        try:
            self.store.upsert_rule(rule, original_key)
        except OSError as exc:
            raise OSError(f"無法寫入設定檔，已保留原規則。{exc}") from exc
        self._sync_engine_rules()
        self._rebuild_rules_list()
        self._refresh_active_apps_panel()
        self._update_tray_menu()

    def _toggle_single_rule(self, app_key: str, enabled: bool) -> None:
        try:
            self.store.set_rule_enabled(app_key, enabled)
        except OSError as exc:
            self._rebuild_rules_list()
            self._update_tray_menu()
            messagebox.showerror("規則未變更", f"已還原原規則，請檢查設定檔或先關閉全域限速。{exc}", parent=self)
            return
        self._sync_engine_rules()
        self._rebuild_rules_list()
        self._update_tray_menu()

    def _delete_rule(self, app_key: str) -> None:
        try:
            self.store.remove_rule(app_key)
        except OSError as exc:
            self._rebuild_rules_list()
            self._update_tray_menu()
            messagebox.showerror("規則未變更", f"已還原原規則，請檢查設定檔或先關閉全域限速。{exc}", parent=self)
            return
        self._sync_engine_rules()
        self._rebuild_rules_list()
        self._refresh_active_apps_panel()
        self._update_tray_menu()

    def _sync_engine_rules(self) -> None:
        rules = self.store.list_rules()
        self.engine.sync_rules(rules, global_enabled=self.store.settings.global_enabled)

    # ---------------- Rules List & Live Apps Rendering ----------------

    def _rebuild_rules_list(self) -> None:
        rules = self.store.list_rules()
        sig = tuple(
            (r.app_key, r.enabled, r.dl_limit_kbps, r.ul_limit_kbps, r.block_all)
            for r in rules
        )
        self._last_rules_signature = sig
        self._rule_row_widgets.clear()

        for child in self.rules_scroll.winfo_children():
            child.destroy()

        if not rules:
            empty = ctk.CTkFrame(self.rules_scroll, fg_color="#0F172A", corner_radius=10)
            empty.pack(fill="x", padx=6, pady=16)
            ctk.CTkLabel(
                empty,
                text="尚未加入任何指定應用限速規則",
                font=ctk.CTkFont(family=FONT_FAMILY, size=14, weight="bold"),
                text_color="#CBD5E1",
            ).pack(pady=(18, 4))
            ctk.CTkLabel(
                empty,
                text="點擊右上角「➕ 新增指定應用」，或從下方執行中清單直接點選「設為限速」即可開始控制網速",
                font=ctk.CTkFont(family=FONT_FAMILY, size=12),
                text_color="#64748B",
            ).pack(pady=(0, 12))
            ctk.CTkButton(
                empty,
                text="➕ 立即選擇要限速的應用",
                height=32,
                fg_color="#2563EB",
                hover_color="#1D4ED8",
                font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"),
                command=lambda: self._open_rule_dialog(),
            ).pack(pady=(0, 18))
            return

        for rule in rules:
            card = ctk.CTkFrame(self.rules_scroll, fg_color="#0F172A", corner_radius=8)
            card.pack(fill="x", padx=4, pady=4)

            sw_var = tk.BooleanVar(value=rule.enabled)
            sw = ctk.CTkSwitch(
                card,
                text="",
                width=46,
                variable=sw_var,
                progress_color="#10B981",
                command=lambda k=rule.app_key, v=sw_var: self._toggle_single_rule(k, bool(v.get())),
            )
            sw.pack(side="left", padx=(14, 6), pady=10)

            # App identity
            name_col = ctk.CTkFrame(card, fg_color="transparent", width=200)
            name_col.pack(side="left", padx=6, pady=8)
            ctk.CTkLabel(
                name_col,
                text=rule.app_key,
                width=195,
                anchor="w",
                font=ctk.CTkFont(family=FONT_FAMILY, size=13, weight="bold"),
                text_color="#F8FAFC" if rule.enabled else "#64748B",
            ).pack(anchor="w")

            sub_text = rule.exe_path or "依執行檔名稱自動套用所有子程序"
            if rule.match_full_path:
                max_len = 27
                if len(sub_text) > max_len:
                    sub_text = "..." + sub_text[-(max_len - 3):]
                sub_text = "[完整路徑] " + sub_text
            elif len(sub_text) > 34:
                sub_text = "..." + sub_text[-31:]
            ctk.CTkLabel(
                name_col,
                text=sub_text,
                width=195,
                anchor="w",
                font=ctk.CTkFont(family=FONT_FAMILY, size=10),
                text_color="#64748B",
            ).pack(anchor="w")

            # Live traffic column
            speed_col = ctk.CTkFrame(card, fg_color="transparent", width=215)
            speed_col.pack(side="left", padx=6, pady=8)
            live_lbl = ctk.CTkLabel(
                speed_col,
                text="↓ 0.0 KB/s   ↑ 0.0 KB/s",
                width=210,
                anchor="w",
                font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"),
                text_color="#38BDF8",
            )
            live_lbl.pack(anchor="w")
            cum_lbl = ctk.CTkLabel(
                speed_col,
                text="累計 ↓ 0 B / ↑ 0 B",
                width=210,
                anchor="w",
                font=ctk.CTkFont(family=FONT_FAMILY, size=10),
                text_color="#64748B",
            )
            cum_lbl.pack(anchor="w")

            # Rule limits description badge
            if not rule.enabled:
                limit_str = "⏸ 規則已停用"
                limit_color = "#64748B"
            elif rule.block_all:
                limit_str = "🚫 完全封鎖（僅限 TCP/UDP 外部連線，不含 ICMP 與本機 loopback）"
                limit_color = "#F87171"
            else:
                limit_str = f"↓ {format_limit_badge(rule.dl_limit_kbps)}  |  ↑ {format_limit_badge(rule.ul_limit_kbps)}"
                limit_color = "#10B981" if rule.has_active_constraint else "#94A3B8"

            ctk.CTkLabel(
                card,
                text=limit_str,
                wraplength=200,
                width=200,
                anchor="w",
                font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"),
                text_color=limit_color,
            ).pack(side="left", padx=6)

            # Action buttons
            actions = ctk.CTkFrame(card, fg_color="transparent")
            actions.pack(side="right", padx=(6, 12))

            ctk.CTkButton(
                actions,
                text="刪除",
                width=52,
                height=28,
                corner_radius=6,
                fg_color="#3F1D28",
                hover_color="#BE123C",
                text_color="#FDA4AF",
                font=ctk.CTkFont(family=FONT_FAMILY, size=11),
                command=lambda k=rule.app_key: self._delete_rule(k),
            ).pack(side="right", padx=(4, 0))

            ctk.CTkButton(
                actions,
                text="⚙ 調整",
                width=64,
                height=28,
                corner_radius=6,
                fg_color="#1E3A8A",
                hover_color="#2563EB",
                font=ctk.CTkFont(family=FONT_FAMILY, size=11, weight="bold"),
                command=lambda r=rule: self._open_rule_dialog(existing_rule=r),
            ).pack(side="right", padx=4)

            self._rule_row_widgets[rule.app_key] = {
                "live_lbl": live_lbl,
                "cum_lbl": cum_lbl,
            }

    def _refresh_active_apps_panel(self) -> None:
        if self._scan_pending:
            return
        self._scan_pending = True

        def scan():
            apps = None
            try:
                apps = list_running_applications(include_system=False)
            finally:
                self._enqueue_ui(lambda: self._apply_active_apps(apps))

        threading.Thread(target=scan, name="RunningApps", daemon=True).start()

    def _apply_active_apps(self, apps) -> None:
        self._scan_pending = False
        if self._quitting or apps is None:
            return
        self._cached_running_apps = apps
        existing_keys = {r.app_key for r in self.store.list_rules()}
        _, _, app_snaps = self.engine.stats.get_snapshot()

        rows = []
        for app in self._cached_running_apps:
            if len(rows) >= 15:
                break
            snap = app_snaps.get(app.app_key)
            if app.connection_count == 0 and (snap is None or (snap.total_dl_bytes == 0 and snap.total_ul_bytes == 0)):
                continue

            dl = format_speed(snap.dl_bytes_per_sec if snap else 0.0)
            ul = format_speed(snap.ul_bytes_per_sec if snap else 0.0)
            rows.append((app, dl, ul))

        signature = (bool(existing_keys), tuple(
            (app.app_key, app.exe_name, app.exe_path, app.connection_count, dl, ul, app.app_key in existing_keys)
            for app, dl, ul in rows
        ))
        if signature == self._apps_signature:
            return
        for child in self.live_scroll.winfo_children():
            child.destroy()

        for app, dl, ul in rows:
            row = ctk.CTkFrame(self.live_scroll, fg_color="#1E293B", corner_radius=6)
            row.pack(fill="x", padx=4, pady=2)

            ctk.CTkLabel(
                row,
                text=app.exe_name,
                width=180,
                anchor="w",
                font=ctk.CTkFont(family=FONT_FAMILY, size=12, weight="bold"),
                text_color="#F1F5F9",
            ).pack(side="left", padx=(10, 6), pady=4)

            ctk.CTkLabel(
                row,
                text=f"連線數: {app.connection_count}   |   ↓ {dl}   ↑ {ul}",
                anchor="w",
                font=ctk.CTkFont(family=FONT_FAMILY, size=11),
                text_color="#94A3B8",
            ).pack(side="left", padx=6)

            if app.app_key in existing_keys:
                ctk.CTkLabel(
                    row,
                    text="✔ 已在限速清單",
                    font=ctk.CTkFont(family=FONT_FAMILY, size=11),
                    text_color="#10B981",
                ).pack(side="right", padx=12)
            else:
                ctk.CTkButton(
                    row,
                    text="＋ 設為限速",
                    width=84,
                    height=24,
                    corner_radius=5,
                    fg_color="#2563EB",
                    hover_color="#1D4ED8",
                    font=ctk.CTkFont(family=FONT_FAMILY, size=11),
                    command=lambda a=app: self._open_rule_dialog(prefill_app=a),
                ).pack(side="right", padx=8, pady=3)

        if not rows:
            ctk.CTkLabel(
                self.live_scroll,
                text="目前無偵測到活躍的外部網路連線程序，可點擊右上角「新增指定應用」選取任意程式。",
                font=ctk.CTkFont(family=FONT_FAMILY, size=11),
                text_color="#64748B",
            ).pack(pady=16)

        self._apps_signature = signature

    # ---------------- Periodic Live Refresh ----------------

    def _compute_engine_state(self) -> tuple[str, int]:
        return AppNetLimiterGUI._state_for_rules(self, self.store.list_rules())

    def _state_for_rules(self, rules) -> tuple[str, int]:
        active_count = sum(1 for r in rules if r.has_active_constraint) if self.store.settings.global_enabled else 0
        if not self.engine.is_admin:
            return ("unprivileged", active_count)
        if not self.engine.driver_active:
            return ("driver_error", active_count)
        if not self.store.settings.global_enabled:
            return ("paused", 0)
        if active_count > 0:
            return ("active", active_count)
        return ("idle", 0)

    def _periodic_refresh(self) -> None:
        if self._quitting:
            return

        self._refresh_metrics()
        # Refresh active apps list every ~4 seconds
        self._active_scan_counter += 1
        if self._active_scan_counter >= 8:
            self._active_scan_counter = 0
            if self.state() != "withdrawn":
                self._refresh_active_apps_panel()

        self._after_refresh = self.after(500, self._periodic_refresh)

    def _refresh_metrics(self):
        sys_dl, sys_ul, snaps = self.engine.stats.get_snapshot()
        rules = self.store.list_rules()
        state, active_count = self._state_for_rules(rules)
        if self.state() != "withdrawn":
            self._update_main_metrics(sys_dl, sys_ul, snaps, state, active_count)

        # Publish live telemetry for Windows 10 Taskbar DeskBand ('工具列(T)')
        publish_telemetry(
            state=state,
            active_count=active_count,
            global_enabled=self.store.settings.global_enabled,
            dl_str=format_speed(sys_dl),
            ul_str=format_speed(sys_ul),
            rules=rules,
        )

        # Update Mini Taskbar Overlay if visible
        if self._overlay is not None and self._overlay.winfo_exists():
            self._overlay.update_metrics(sys_dl, sys_ul, active_count, state)

        # Update System Tray Icon & Tooltip (respecting Win32 127-char szTip limit)
        if self._tray_icon is not None:
            if state != self._last_tray_state:
                self._last_tray_state = state
                try:
                    self._tray_icon.icon = create_app_image(64, state=state)
                except Exception:
                    pass
            tip = (
                f"AppNetLimiter 網路限速器\n"
                f"↓ {format_speed(sys_dl)} | ↑ {format_speed(sys_ul)}\n"
                f"啟用規則: {active_count} 個"
            )
            try:
                if tip[:120] != self._last_tip:
                    self._tray_icon.title = tip[:120]
                    self._last_tip = tip[:120]
            except Exception:
                pass

    def _update_main_metrics(self, sys_dl, sys_ul, snaps, state, active_count):
        # Update status badge
        if state == "active":
            _update_label(self.status_badge,
                text=f"● 核心限速運作中（{active_count} 個指定應用受控）",
                text_color="#10B981",
            )
        elif state == "idle":
            _update_label(self.status_badge,
                text="● 流量監控就緒（目前無啟用中的限速上限，零封包延遲）",
                text_color="#38BDF8",
            )
        elif state == "driver_error":
            action = "自動重試中" if self.engine.last_error.startswith("WinDivert NETWORK") else "點此重試"
            _update_label(self.status_badge, text=f"● 驅動錯誤（{action}）{self.engine.last_error}", text_color="#F87171")
        elif state == "paused":
            _update_label(self.status_badge,
                text="● 全域限速已暫停（所有應用以全速連線）",
                text_color="#F59E0B",
            )
        else:
            _update_label(self.status_badge,
                text=f"● 預覽／設定模式（{self.engine.last_error or '需系統管理員權限啟用核心'}）",
                text_color="#FBBF24",
            )

        # Update header totals
        _update_label(self.total_dl_label, text=f"↓ 總下載  {format_speed(sys_dl)}")
        _update_label(self.total_ul_label, text=f"↑ 總上傳  {format_speed(sys_ul)}")

        # Update Taskbar Window Title
        if self.store.settings.show_speed_in_taskbar_title:
            title = f"AppNetLimiter — ↑ {format_speed(sys_ul)} ↓ {format_speed(sys_dl)}"
            if title != self._last_title:
                self.title(title)
                self._last_title = title

        # Update per-rule live speed rows
        for app_key, widgets in list(self._rule_row_widgets.items()):
            snap: Optional[AppTrafficSnapshot] = snaps.get(app_key)
            if snap is None:
                dl_bps, ul_bps, tot_dl, tot_ul, drops = 0.0, 0.0, 0, 0, 0
            else:
                dl_bps = snap.dl_bytes_per_sec
                ul_bps = snap.ul_bytes_per_sec
                tot_dl = snap.total_dl_bytes
                tot_ul = snap.total_ul_bytes
                drops = snap.dropped_packets

            _update_label(widgets["live_lbl"], text=f"↓ {format_speed(dl_bps)}   ↑ {format_speed(ul_bps)}")
            drop_suffix = f" · 節流 {drops}" if drops > 0 else ""
            _update_label(widgets["cum_lbl"],
                text=f"累計 ↓ {format_bytes(tot_dl)} / ↑ {format_bytes(tot_ul)}{drop_suffix}"
            )

    # ---------------- Mini Overlay & System Tray Integration ----------------

    def _toggle_overlay(self) -> None:
        visible = self._overlay is not None and self._overlay.winfo_exists()
        self._set_overlay_visible(not visible)

    def _set_overlay_visible(self, visible: bool, persist=True) -> None:
        self.store.settings.show_mini_overlay = bool(visible)
        if persist:
            self._save_config_safe("浮動視窗")
        if visible:
            if self._overlay is None or not self._overlay.winfo_exists():
                self._overlay = MiniOverlayWindow(
                    self,
                    on_restore=self.restore_from_tray,
                    on_hide=lambda: self._set_overlay_visible(False),
                )
            self.overlay_btn.configure(fg_color="#2563EB", text="📌 隱藏懸浮窗")
        else:
            if self._overlay is not None and self._overlay.winfo_exists():
                self._overlay.destroy()
            self._overlay = None
            self.overlay_btn.configure(fg_color="#334155", text="📌 懸浮流量窗")
        self._update_tray_menu()

    def _enqueue_ui(self, func: Callable[[], None]) -> None:
        self._ui_queue.put(func)

    def _drain_ui_queue(self) -> None:
        if self._quitting:
            return
        if self._wake_event_handle and os.name == "nt":
            try:
                import ctypes

                if kernel32.WaitForSingleObject(self._wake_event_handle, 0) == 0:
                    self.restore_from_tray()
            except Exception:
                pass
        self._ipc_tick = (self._ipc_tick + 1) % 3
        ipc_cmd = self._deskband_poller.poll_command() if self._ipc_tick == 0 else None
        if ipc_cmd == "SHOW":
            self.restore_from_tray()
        elif ipc_cmd == "TOGGLE_GLOBAL":
            self._tray_toggle_global()
        while True:
            try:
                fn = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                fn()
            except Exception:
                pass
            if self._quitting:
                return
        self._after_queue = self.after(100, self._drain_ui_queue)

    def _build_tray_menu(self) -> pystray.Menu:
        items = [
            pystray.MenuItem(
                "開啟主視窗",
                lambda _icon, _item: self._enqueue_ui(self.restore_from_tray),
                default=True,
            ),
            pystray.MenuItem(
                "啟用全域網路限速",
                lambda _icon, _item: self._enqueue_ui(self._tray_toggle_global),
                checked=lambda _item: bool(self.store.settings.global_enabled),
            ),
            pystray.MenuItem(
                "顯示桌面懸浮流量窗",
                lambda _icon, _item: self._enqueue_ui(self._toggle_overlay),
                checked=lambda _item: bool(self.store.settings.show_mini_overlay),
            ),
            pystray.Menu.SEPARATOR,
        ]

        rules = self.store.list_rules()
        if rules:
            for r in rules[:10]:
                desc = "完全封鎖（僅限 TCP/UDP 外部連線，不含 ICMP 與本機 loopback）" if r.block_all else f"↓{format_limit_badge(r.dl_limit_kbps)} ↑{format_limit_badge(r.ul_limit_kbps)}"
                items.append(
                    pystray.MenuItem(
                        f"{r.app_key} ({desc})",
                        self._make_tray_rule_toggler(r.app_key),
                        checked=self._make_tray_rule_checker(r.app_key),
                    )
                )
            items.append(pystray.Menu.SEPARATOR)

        items.append(
            pystray.MenuItem(
                "完全結束程式（恢復全速）",
                lambda _icon, _item: self._enqueue_ui(self.quit_application),
            )
        )
        return pystray.Menu(*items)

    def _make_tray_rule_toggler(self, app_key: str):
        def _handler(_icon, _item) -> None:
            def _apply() -> None:
                cur = self.store.get_rule(app_key)
                if cur is not None:
                    self._toggle_single_rule(app_key, not cur.enabled)

            self._enqueue_ui(_apply)

        return _handler

    def _make_tray_rule_checker(self, app_key: str):
        def _check(_item) -> bool:
            cur = self.store.get_rule(app_key)
            return bool(cur and cur.enabled)

        return _check

    def _tray_toggle_global(self) -> None:
        new_val = not self.store.settings.global_enabled
        self.global_switch_var.set(new_val)
        self._on_toggle_global()

    def _start_system_tray(self) -> None:
        if self._quitting:
            return
        state, _ = self._compute_engine_state()
        self._last_tray_state = state
        self._last_tip = None
        img = create_app_image(64, state=state)
        self._tray_icon = pystray.Icon(
            "AppNetLimiter",
            img,
            "AppNetLimiter 網路限速器",
            menu=self._build_tray_menu(),
        )
        threading.Thread(target=self._tray_icon.run, name="SystemTrayThread", daemon=True).start()

    def _update_tray_menu(self) -> None:
        if self._tray_icon is not None:
            try:
                self._tray_icon.menu = self._build_tray_menu()
                self._tray_icon.update_menu()
            except Exception:
                pass

    def _on_window_close_button(self) -> None:
        if self._reloading_tray:
            return
        if self.store.settings.close_to_tray and self._tray_icon is not None:
            self.hide_to_tray()
        else:
            self.quit_application()

    def hide_to_tray(self) -> None:
        """Minimize window to Windows Taskbar Notification Area (System Tray)."""
        self.withdraw()
        if self._tray_icon is not None:
            try:
                self._tray_icon.notify(
                    "仍在背景維持指定應用的網路限速，點擊右下角工作列圖示即可開啟。",
                    "AppNetLimiter 已縮至工作列系統匣",
                )
            except Exception:
                pass

    def restore_from_tray(self) -> None:
        """Restore and bring main window to foreground on the Windows Taskbar."""
        self.deiconify()
        self.state("normal")
        self.lift()
        self.focus_force()
        self._refresh_metrics()
        self._refresh_active_apps_panel()

    def _reload_explorer_and_tray(self) -> None:
        if self._quitting or self._reloading_tray:
            return
        self._reloading_tray = True
        if self._tray_icon is not None:
            try:
                self._tray_icon.stop()
            except Exception:
                pass
            self._tray_icon = None

        def finish(ok):
            self._reloading_tray = False
            if self._quitting:
                return
            if not ok:
                self.restore_from_tray()
                messagebox.showwarning("工作列", "請手動重新啟動 explorer.exe。", parent=self)
            self._start_system_tray()

        def restart():
            ok = restart_explorer_shell()
            if not self._quitting:
                self._enqueue_ui(lambda: self.after(2000, finish, ok))

        threading.Thread(target=restart, daemon=True).start()

    def _prompt_if_stale_deskband(self) -> None:
        if self._quitting or not is_explorer_holding_stale_deskband():
            return
        if messagebox.askyesno(
            "套用新版工作列網速工具列",
            "偵測到您的 Windows 工作列目前仍載入舊版工具列快取（因此仍顯示舊版藍色圓圈與重疊位置）。\n\n"
            "是否立即重新整理 Windows 工作列（約 1 秒），套用新版「即時上下載網速」與「防滑鼠電量圖示重疊」修正？",
            parent=self,
        ):
            self._reload_explorer_and_tray()

    def _show_deskband_dialog(self) -> None:
        registered = is_deskband_registered()
        if registered:
            ans = messagebox.askyesnocancel(
                "Windows 工作列「即時上下載網速工具列」設定",
                "✔ 即時網速工具列目前已註冊！\n\n"
                "開啟與查看即時上傳／下載速度方式：\n"
                "1. 在下方 Windows 工作列空白處按「滑鼠右鍵」\n"
                "2. 移至「工具列(T)」→ 勾選「AppNetLimiter」\n"
                "3. 工具列會獨立即時顯示 ↑ 上傳 與 ↓ 下載 速度，並自動避開滑鼠電量等第三方工作列圖示！\n\n"
                "按「是」：更新並重新整理 Windows 工作列（立即套用新版）\n"
                "按「否」：從工具列(T)選單移除註冊\n"
                "按「取消」：關閉此視窗",
                parent=self,
            )
            if ans is True:
                ok, msg = register_deskband()
                if ok:
                    self._reload_explorer_and_tray()
                messagebox.showinfo("工具列更新結果", msg, parent=self)
            elif ans is False:
                ok, msg = unregister_deskband()
                messagebox.showinfo("工具列移除結果", msg, parent=self)
        else:
            if messagebox.askyesno(
                "安裝至 Windows 工作列「工具列(T)」",
                "是否將「即時上傳與下載網速監控工具列」註冊至 Windows 工作列右鍵「工具列(T)」選單？",
                parent=self,
            ):
                ok, msg = register_deskband()
                if ok and is_explorer_holding_stale_deskband():
                    self._reload_explorer_and_tray()
                messagebox.showinfo("工具列註冊結果", msg, parent=self)

    def quit_application(self) -> None:
        """Stop WinDivert engine, remove tray icon, and terminate cleanly."""
        if self._quitting:
            return
        self._quitting = True
        for timer in (self._after_queue, self._after_refresh):
            if timer is not None:
                try:
                    self.after_cancel(timer)
                except tk.TclError:
                    pass
        self._after_queue = None
        self._after_refresh = None
        clear_telemetry()
        try:
            if self._overlay is not None and self._overlay.winfo_exists():
                self._overlay.destroy()
        except Exception:
            pass
        try:
            if self._tray_icon is not None:
                self._tray_icon.stop()
        except Exception:
            pass
        try:
            self.engine.stop()
        except Exception:
            pass
        self.quit()
        self.destroy()
