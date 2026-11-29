"""Persistent configuration and per-application speed limit rule management."""

from __future__ import annotations

import dataclasses
import json
import os
import sys
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Optional


def get_app_data_dir() -> str:
    """Return persistent %LOCALAPPDATA%\\AppNetLimiter directory."""
    appdata = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    cfg_dir = os.path.join(appdata, "AppNetLimiter")
    os.makedirs(cfg_dir, exist_ok=True)
    return cfg_dir


def get_default_config_dir() -> str:
    """Use portable config next to .exe if already present; otherwise store cleanly in %LOCALAPPDATA%\\AppNetLimiter."""
    if getattr(sys, "frozen", False):
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        if os.path.isfile(os.path.join(exe_dir, "limiter_config.json")):
            return exe_dir
        return get_app_data_dir()
    return os.path.dirname(os.path.abspath(__file__))


def normalize_app_key(exe_name_or_path: str) -> str:
    """Normalize an executable name/path to lowercase basename (e.g. 'chrome.exe') for matching."""
    cleaned = exe_name_or_path.strip().strip('"')
    base = os.path.basename(cleaned).lower()
    if base and not base.endswith(".exe"):
        base += ".exe"
    return base


@dataclass
class AppRule:
    """Bandwidth limit configuration for a target application."""

    app_key: str                  # Normalized exe name, e.g. 'chrome.exe'
    display_name: str             # Friendly label, e.g. 'Google Chrome (chrome.exe)'
    exe_path: str = ""            # Optional full executable path (if matched specifically)
    match_full_path: bool = False # False = match by exe name (recommended for multi-process apps)
    dl_limit_kbps: float = 0.0    # Download limit in KB/s (0 = unlimited)
    ul_limit_kbps: float = 0.0    # Upload limit in KB/s (0 = unlimited)
    enabled: bool = True          # Whether this rule is enabled
    block_all: bool = False       # Whether to completely block all network packets for this app

    @property
    def dl_bytes_per_sec(self) -> float:
        return max(0.0, float(self.dl_limit_kbps) * 1024.0)

    @property
    def ul_bytes_per_sec(self) -> float:
        return max(0.0, float(self.ul_limit_kbps) * 1024.0)

    @property
    def has_active_constraint(self) -> bool:
        if not self.enabled:
            return False
        return self.block_all or self.dl_limit_kbps > 0 or self.ul_limit_kbps > 0


@dataclass
class AppSettings:
    """Global application preferences."""

    global_enabled: bool = True
    close_to_tray: bool = True
    start_minimized: bool = False
    show_speed_in_taskbar_title: bool = True
    show_mini_overlay: bool = False
    auto_request_admin: bool = True
    theme_mode: str = "dark"  # "dark", "light", "system"


class ConfigStore:
    """Thread-safe JSON persistence for rules and settings."""

    def __init__(self, config_path: Optional[str] = None) -> None:
        self._lock = threading.RLock()
        if config_path is None:
            config_path = os.path.join(get_default_config_dir(), "limiter_config.json")
        self.config_path = config_path
        self.settings = AppSettings()
        self._rules: Dict[str, AppRule] = {}
        self.load()

    def load(self) -> None:
        with self._lock:
            if not os.path.exists(self.config_path):
                return
            try:
                with open(self.config_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                settings_raw = data.get("settings", {})
                valid_setting_fields = {f.name for f in dataclasses.fields(AppSettings)}
                filtered_settings = {k: v for k, v in settings_raw.items() if k in valid_setting_fields}
                self.settings = AppSettings(**filtered_settings)

                valid_rule_fields = {f.name for f in dataclasses.fields(AppRule)}
                loaded_rules: Dict[str, AppRule] = {}
                for item in data.get("rules", []):
                    filtered_rule = {k: v for k, v in item.items() if k in valid_rule_fields}
                    if "app_key" in filtered_rule:
                        key = normalize_app_key(filtered_rule["app_key"])
                        filtered_rule["app_key"] = key
                        loaded_rules[key] = AppRule(**filtered_rule)
                self._rules = loaded_rules
            except Exception:
                # Keep defaults if file is corrupted
                pass

    def save(self) -> None:
        with self._lock:
            os.makedirs(os.path.dirname(os.path.abspath(self.config_path)), exist_ok=True)
            payload = {
                "settings": dataclasses.asdict(self.settings),
                "rules": [dataclasses.asdict(r) for r in self._rules.values()],
            }
            tmp_path = self.config_path + ".tmp"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
            os.replace(tmp_path, self.config_path)

    def list_rules(self) -> List[AppRule]:
        with self._lock:
            return [dataclasses.replace(r) for r in self._rules.values()]

    def get_rule(self, app_key: str) -> Optional[AppRule]:
        key = normalize_app_key(app_key)
        with self._lock:
            r = self._rules.get(key)
            return dataclasses.replace(r) if r else None

    def upsert_rule(self, rule: AppRule) -> AppRule:
        key = normalize_app_key(rule.app_key)
        rule.app_key = key
        if not rule.display_name:
            rule.display_name = key
        with self._lock:
            self._rules[key] = dataclasses.replace(rule)
            self.save()
            return dataclasses.replace(self._rules[key])

    def remove_rule(self, app_key: str) -> bool:
        key = normalize_app_key(app_key)
        with self._lock:
            if key in self._rules:
                del self._rules[key]
                self.save()
                return True
            return False

    def set_rule_enabled(self, app_key: str, enabled: bool) -> Optional[AppRule]:
        key = normalize_app_key(app_key)
        with self._lock:
            if key in self._rules:
                self._rules[key].enabled = bool(enabled)
                self.save()
                return dataclasses.replace(self._rules[key])
            return None
