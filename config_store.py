"""Persistent configuration and per-application speed limit rule management."""

from __future__ import annotations

import dataclasses
import json
import math
from pathlib import Path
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
    block_all: bool = False       # Block external TCP/UDP only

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
        self.config_path = os.fspath(config_path)
        self.settings = AppSettings()
        self._rules: Dict[str, AppRule] = {}
        self.load()

    def load(self) -> None:
        with self._lock:
            self.load_errors = []
            self.load_warning = ""
            self._save_blocked = False
            path = Path(self.config_path)
            try:
                raw = path.read_bytes()
            except FileNotFoundError:
                return
            except OSError as exc:
                self._save_blocked = True
                self.load_warning = f"無法讀取設定，已停止儲存：{exc}"
                return
            try:
                data = json.loads(raw.decode("utf-8-sig"))
                if not isinstance(data, dict):
                    raise ValueError("設定根節點必須為物件")
            except (ValueError, RecursionError) as exc:
                self.load_errors.append(str(exc))
                data = {}

            settings = AppSettings()
            values = data.get("settings", {})
            if not isinstance(values, dict):
                self.load_errors.append("settings")
                values = {}
            for key, value in values.items():
                if key not in vars(settings):
                    continue
                valid = value in ("dark", "light", "system") if key == "theme_mode" else type(value) is bool
                if valid:
                    setattr(settings, key, value)
                else:
                    self.load_errors.append(f"settings.{key}")

            rules = {}
            items = data.get("rules", [])
            if not isinstance(items, list):
                self.load_errors.append("rules")
                items = []
            for index, item in enumerate(items):
                try:
                    if not isinstance(item, dict):
                        raise ValueError("格式")
                    rule = AppRule(**{k: v for k, v in item.items() if k in AppRule.__dataclass_fields__})
                    for key, value in vars(rule).items():
                        if key.endswith("_kbps"):
                            valid = type(value) in (float, int) and value >= 0 and math.isfinite(value * 1024.0)
                        elif key in ("enabled", "block_all", "match_full_path"):
                            valid = type(value) is bool
                        else:
                            valid = isinstance(value, str)
                        if not valid:
                            raise ValueError(key)
                    rule.app_key = normalize_app_key(rule.app_key)
                    if not rule.app_key or rule.app_key in rules:
                        raise ValueError("app_key")
                    rules[rule.app_key] = rule
                except (TypeError, ValueError, OverflowError) as exc:
                    self.load_errors.append(f"rules[{index}] {exc}")

            if self.load_errors:
                backup = Path(self.config_path + ".bak")
                self.load_warning = "已略過無效設定或規則：" + "、".join(self.load_errors[:5])
                try:
                    with backup.open("xb") as f:
                        f.write(raw)
                except FileExistsError:
                    self.load_warning += "\n已保留既有備份，請在儲存前另存原檔。"
                except OSError as exc:
                    self._save_blocked = True
                    self.load_warning += f"\n備份失敗，已停止儲存：{exc}"
                else:
                    self.load_warning += f"\n原檔備份：{backup}"
            self.settings, self._rules = settings, rules

    def save(self) -> None:
        with self._lock:
            if self._save_blocked:
                raise OSError(self.load_warning)
            os.makedirs(os.path.dirname(os.path.abspath(self.config_path)), exist_ok=True)
            payload = {
                "settings": dataclasses.asdict(self.settings),
                "rules": [dataclasses.asdict(r) for r in self._rules.values()],
            }
            tmp_path = self.config_path + ".tmp"
            try:
                with open(tmp_path, "w", encoding="utf-8") as f:
                    json.dump(payload, f, ensure_ascii=False, indent=2)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, self.config_path)
            except Exception:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
                raise

    def list_rules(self) -> List[AppRule]:
        with self._lock:
            return [dataclasses.replace(r) for r in self._rules.values()]

    def get_rule(self, app_key: str) -> Optional[AppRule]:
        key = normalize_app_key(app_key)
        with self._lock:
            r = self._rules.get(key)
            return dataclasses.replace(r) if r else None

    def _save_rules(self, previous):
        try:
            self.save()
        except OSError:
            self._rules = previous
            raise

    def upsert_rule(self, rule: AppRule, original_key: Optional[str] = None) -> AppRule:
        key = normalize_app_key(rule.app_key)
        rule.app_key = key
        if not rule.display_name:
            rule.display_name = key
        with self._lock:
            previous = self._rules.copy()
            if original_key:
                original_key = normalize_app_key(original_key)
            if original_key and original_key != key:
                self._rules.pop(original_key, None)
            self._rules[key] = dataclasses.replace(rule)
            self._save_rules(previous)
            return dataclasses.replace(self._rules[key])

    def remove_rule(self, app_key: str) -> bool:
        key = normalize_app_key(app_key)
        with self._lock:
            previous = self._rules.copy()
            if key in self._rules:
                del self._rules[key]
                self._save_rules(previous)
                return True
            return False

    def set_rule_enabled(self, app_key: str, enabled: bool) -> Optional[AppRule]:
        key = normalize_app_key(app_key)
        with self._lock:
            previous = self._rules.copy()
            if key in self._rules:
                self._rules[key] = dataclasses.replace(self._rules[key], enabled=bool(enabled))
                self._save_rules(previous)
                return dataclasses.replace(self._rules[key])
            return None
