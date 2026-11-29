"""Process discovery and high-speed socket-port-to-application mapper."""

from __future__ import annotations

import os
import socket
import threading
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import psutil

from config_store import normalize_app_key


SYSTEM_SKIP_NAMES = {
    "system idle process",
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "lsass.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "memory compression",
}


@dataclass
class RunningAppInfo:
    """Aggregated information about a running executable on the system."""

    app_key: str           # e.g. 'chrome.exe'
    exe_name: str          # Original case name, e.g. 'chrome.exe'
    exe_path: str          # Full path if accessible
    process_count: int     # Number of processes belonging to this executable
    connection_count: int  # Active inet TCP/UDP sockets
    sample_pid: int


class PortProcessMapper:
    """Thread-safe mapping between local (protocol, port) and executable identity."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        # (proto_num, local_port) -> (pid, app_key, exe_path, updated_at)
        self._port_map: Dict[Tuple[int, int], Tuple[int, str, str, float]] = {}
        # pid -> (app_key, exe_path, expire_ts)
        self._pid_cache: Dict[int, Tuple[str, str, float]] = {}
        self._last_full_scan = 0.0

    def resolve_pid(self, pid: int) -> Tuple[str, str]:
        """Resolve a Windows PID to (normalized_app_key, exe_path) with caching."""
        if pid <= 4:
            return ("system", "")
        now = time.monotonic()
        with self._lock:
            cached = self._pid_cache.get(pid)
            if cached and cached[2] > now:
                return (cached[0], cached[1])

        app_key = ""
        exe_path = ""
        try:
            proc = psutil.Process(pid)
            name = proc.name()
            app_key = normalize_app_key(name)
            try:
                exe_path = proc.exe()
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                exe_path = ""
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            return ("", "")

        if app_key:
            with self._lock:
                self._pid_cache[pid] = (app_key, exe_path, now + 30.0)
        return (app_key, exe_path)

    def register_flow_event(self, protocol: int, local_port: int, pid: int, deleted: bool = False) -> None:
        """Update mapping immediately from WinDivert Layer.FLOW kernel notification."""
        if local_port <= 0:
            return
        key = (int(protocol), int(local_port))
        if deleted:
            return
        app_key, exe_path = self.resolve_pid(pid)
        if app_key:
            now = time.monotonic()
            with self._lock:
                self._port_map[key] = (pid, app_key, exe_path, now)

    def refresh_from_system(self) -> None:
        """Scan active TCP/UDP sockets via psutil to seed and reconcile port mappings."""
        now = time.monotonic()
        new_entries: Dict[Tuple[int, int], Tuple[int, str, str, float]] = {}
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError):
            return

        for c in conns:
            if not c.laddr or not c.pid:
                continue
            lport = c.laddr.port
            if lport <= 0:
                continue
            proto = 6 if c.type == socket.SOCK_STREAM else (17 if c.type == socket.SOCK_DGRAM else 0)
            if proto == 0:
                continue
            app_key, exe_path = self.resolve_pid(c.pid)
            if app_key:
                new_entries[(proto, lport)] = (c.pid, app_key, exe_path, now)

        with self._lock:
            # Preserve very recent Layer.FLOW entries (within last 15s) that might have raced with snapshot
            merged: Dict[Tuple[int, int], Tuple[int, str, str, float]] = {}
            for k, val in self._port_map.items():
                if now - val[3] < 15.0:
                    merged[k] = val
            merged.update(new_entries)
            self._port_map = merged
            self._pid_cache = {
                pid: val for pid, val in self._pid_cache.items() if val[2] > now
            }
            self._last_full_scan = now

    def lookup(self, protocol: int, local_port: int) -> Tuple[str, str]:
        """Fast O(1) lookup for packet handler: returns (app_key, exe_path) or ('', '')."""
        with self._lock:
            entry = self._port_map.get((protocol, local_port))
            if entry is not None:
                return (entry[1], entry[2])
        return ("", "")


def list_running_applications(include_system: bool = False) -> List[RunningAppInfo]:
    """Enumerate running applications grouped by executable, sorted by network activity first."""
    conn_counts_by_pid: Dict[int, int] = {}
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.pid:
                conn_counts_by_pid[c.pid] = conn_counts_by_pid.get(c.pid, 0) + 1
    except (psutil.AccessDenied, OSError):
        pass

    grouped: Dict[str, RunningAppInfo] = {}
    own_pid = os.getpid()

    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            info = proc.info
            pid = info.get("pid") or 0
            name = (info.get("name") or "").strip()
            if not name or pid <= 4 or pid == own_pid:
                continue
            app_key = normalize_app_key(name)
            if not include_system and app_key in SYSTEM_SKIP_NAMES:
                continue
            exe_path = info.get("exe") or ""
            # Skip core Windows system32 background services unless include_system=True
            if not include_system and exe_path:
                lower_path = exe_path.lower()
                if lower_path.startswith("c:\\windows\\system32\\") and app_key not in (
                    "curl.exe",
                    "powershell.exe",
                    "cmd.exe",
                    "mstsc.exe",
                ):
                    if conn_counts_by_pid.get(pid, 0) == 0:
                        continue

            conns = conn_counts_by_pid.get(pid, 0)
            if app_key not in grouped:
                grouped[app_key] = RunningAppInfo(
                    app_key=app_key,
                    exe_name=name,
                    exe_path=exe_path,
                    process_count=1,
                    connection_count=conns,
                    sample_pid=pid,
                )
            else:
                existing = grouped[app_key]
                existing.process_count += 1
                existing.connection_count += conns
                if not existing.exe_path and exe_path:
                    existing.exe_path = exe_path
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue

    # Sort: apps with active network connections first (descending), then alphabetically
    return sorted(
        grouped.values(),
        key=lambda item: (-item.connection_count, item.app_key),
    )
