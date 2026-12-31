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
        self._lock = threading.Lock()
        # (family, proto_num, local_port) -> (pid, app_key, exe_path, updated_at)
        self._port_map: Dict[Tuple[int, int, int], Tuple[int, str, str, float]] = {}
        # pid -> (app_key, exe_path, expire_ts)
        self._pid_cache: Dict[int, Tuple[str, str, float]] = {}
        self._flows = {}
        self._dual = {}
        self._last_full_scan = 0.0

        self.on_change = None

    def clear_flows(self):
        """FLOW deletions cannot be matched across driver sessions."""
        with self._lock:
            self._flows.clear()
            self._port_map.clear()
            self._dual.clear()
            self._pid_cache.clear()

    def snapshot(self):
        with self._lock:
            return self._port_map.copy()

    def _set_entry(self, key, entry=None):
        """Called under _lock. Listener may schedule work but must not read the mapper."""
        old = self._port_map.get(key)
        if entry is None:
            self._port_map.pop(key, None)
        else:
            self._port_map[key] = entry
        if self.on_change and (old and old[1:3]) != (entry and entry[1:3]):
            self.on_change(old, entry)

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
            with self._lock:
                if self._pid_cache.get(pid) is cached:
                    self._pid_cache[pid] = ("", "", now + 5.0)
            return ("", "")

        if app_key:
            with self._lock:
                self._pid_cache[pid] = (app_key, exe_path, now + 30.0)
        return (app_key, exe_path)

    def register_flow_event(self, protocol: int, local_port: int, pid: Optional[int] = None, deleted: bool = False, family: int = socket.AF_INET,
                            remote_addr="", remote_port=0) -> None:
        """Update mapping immediately from WinDivert Layer.FLOW kernel notification."""
        if local_port <= 0:
            return
        key = (family, int(protocol), int(local_port))
        if not pid or pid < 0:
            return
        owner = (key, pid)
        endpoint = (remote_addr, remote_port)
        pending = (pid, "", "", time.monotonic())
        with self._lock:
            if deleted:
                flows = self._flows.get(owner)
                if flows:
                    if endpoint in flows:
                        flows[endpoint] -= 1
                        if not flows[endpoint]:
                            del flows[endpoint]
                    if flows:
                        return
                    del self._flows[owner]
                current = self._port_map.get(key)
                if current and current[0] == pid:
                    self._set_entry(key)
                return
            flows = self._flows.setdefault(owner, {})
            flows[endpoint] = flows.get(endpoint, 0) + 1
            current = self._port_map.get(key)
            if current and current[0] == pid and current[1]:
                refreshed = (*current[:3], pending[3])
                self._port_map[key] = refreshed
                if self._dual.get(key) is current:
                    self._dual[key] = refreshed
                return
            self._set_entry(key, pending)
        app_key, exe_path = self.resolve_pid(pid)
        with self._lock:
            if self._port_map.get(key) is pending:
                if app_key:
                    self._set_entry(key, (pid, app_key, exe_path, pending[3]))
                else:
                    self._set_entry(key)
                    self._flows.pop(owner, None)

    def refresh_from_system(self) -> None:
        """Scan active TCP/UDP sockets via psutil to seed and reconcile port mappings."""
        now = time.monotonic()
        with self._lock:
            before = self._port_map.copy()
        new_entries: Dict[Tuple[int, int, int], Tuple[int, str, str, float]] = {}
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError):
            return

        dual = {}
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
            key = (c.family, proto, lport)
            new_entries[key] = (c.pid, app_key, exe_path, now)
            ip = getattr(c.laddr, "ip", None)
            if c.family == socket.AF_INET6 and ip is not None and (ip in ("", "::") or ip.lower().startswith("::ffff:")):
                dual[key] = new_entries[key]
                new_entries.setdefault((socket.AF_INET, proto, lport), new_entries[key])

        with self._lock:
            self._dual = dual
            # A FLOW update or deletion during the scan supersedes its snapshot.
            for key, entry in new_entries.items():
                if self._port_map.get(key) is before.get(key):
                    if entry[1]:
                        self._set_entry(key, entry)
                    elif key in before and before[key][0] != entry[0]:
                        self._set_entry(key)
            cutoff = time.monotonic() - 20
            for key, entry in list(self._port_map.items()):
                if entry[3] <= cutoff and (key, entry[0]) not in self._flows:
                    self._set_entry(key)
            self._pid_cache = {
                pid: val for pid, val in self._pid_cache.items() if val[2] > now
            }
            self._last_full_scan = now

    def lookup(self, protocol: int, local_port: int, family: int = socket.AF_INET) -> Tuple[str, str]:
        """Fast O(1) lookup for packet handler: returns (app_key, exe_path) or ('', '')."""
        with self._lock:
            key = (family, protocol, local_port)
            entry = self._port_map.get(key)
            if entry and (key, entry[0]) not in self._flows and time.monotonic() - entry[3] >= 20:
                self._set_entry(key)
                entry = None
            if entry is None and family == socket.AF_INET:
                v6 = (socket.AF_INET6, protocol, local_port)
                candidate = self._dual.get(v6)
                if candidate and self._port_map.get(v6) is candidate and (
                    (v6, candidate[0]) in self._flows or time.monotonic() - candidate[3] < 20
                ):
                    entry = candidate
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
    system32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "system32").lower() + "\\"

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
                if lower_path.startswith(system32) and app_key not in (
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
