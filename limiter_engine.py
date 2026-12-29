"""Core per-application network bandwidth limiter and real-time traffic monitor engine.

Uses WinDivert (via pydivert):
1. Layer.FLOW (SNIFF | RECV_ONLY): Instant zero-overhead kernel socket -> PID notifications.
2. Layer.NETWORK:
   - Passive SNIFF | RECV_ONLY handle when no rules are actively throttling (0% impact on system network).
   - Active packet shaping handle using Virtual-Time Token Pacing + Bounded Tail-Drop when rules are active.
"""

from __future__ import annotations

import collections
import ctypes
import heapq
import hashlib
import stat
import subprocess
import tempfile
from win_handles import SECURITY_ATTRIBUTES, advapi32, descriptor, kernel32, shell32
import logging
import os
import shutil
import socket
import sys
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

import psutil

from config_store import AppRule, normalize_app_key
from process_scanner import PortProcessMapper

logger = logging.getLogger(__name__)

def _check_path(path, directory=False):
    info = os.lstat(path)
    if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise PermissionError(f"拒絕重新解析點：{path}")
    if directory:
        if not stat.S_ISDIR(info.st_mode):
            raise NotADirectoryError(path)
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise PermissionError(f"拒絕非一般檔案或硬連結：{path}")


_LOCKED_ACL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)"


def _protect(path):
    # Reject pre-created user-owned objects before replacing any explicit ACEs.
    size = ctypes.c_ulong()
    advapi32.GetFileSecurityW(path, 1, None, 0, ctypes.byref(size))
    buf = ctypes.create_string_buffer(size.value)
    owner = ctypes.c_void_p()
    defaulted = ctypes.c_int()
    if not (advapi32.GetFileSecurityW(path, 1, buf, size, ctypes.byref(size))
            and advapi32.GetSecurityDescriptorOwner(buf, ctypes.byref(owner), ctypes.byref(defaulted))
            and any(advapi32.IsWellKnownSid(owner, sid) for sid in (22, 26))):
        raise PermissionError(f"非 SYSTEM 或 Administrators 擁有：{path}")
    with descriptor(_LOCKED_ACL) as sd:
        if not advapi32.SetFileSecurityW(path, 0x80000004, sd):
            raise ctypes.WinError(ctypes.get_last_error())


def protected_directory(variable, leaf):
    root = ctypes.create_unicode_buffer(260)
    if shell32.SHGetFolderPathW(None, {"ProgramData": 35, "ProgramFiles": 38}[variable], None, 0, root):
        raise PermissionError(variable)
    path = root.value
    _check_path(path, True)
    system = ctypes.create_unicode_buffer(260)
    if not 0 < kernel32.GetSystemDirectoryW(system, len(system)) < len(system):
        raise PermissionError("System32")
    for name in ("AppNetLimiter", leaf):
        path = os.path.join(path, name)
        # Assign the group owner atomically, even with a per-user default owner.
        with descriptor("O:BA" + _LOCKED_ACL) as sd:
            sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), sd, False)
            if not kernel32.CreateDirectoryW(path, ctypes.byref(sa)):
                error = ctypes.get_last_error()
                if error != 183:
                    raise ctypes.WinError(error)
        _check_path(path, True)
        _protect(path)
        result = subprocess.run(
            [os.path.join(system.value, "icacls.exe"), path, "/inheritance:r", "/grant:r",
             "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX"],
            creationflags=subprocess.CREATE_NO_WINDOW, capture_output=True)
        if result.returncode:
            raise PermissionError(f"無法鎖定 ACL：{path}")
        _check_path(path, True)
    return path


def _sha256(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


def _set_staged_owner(path):
    with descriptor("O:BA") as sd:
        if not advapi32.SetFileSecurityW(path, 1, sd):
            raise ctypes.WinError(ctypes.get_last_error())


def install_verified(src, dst):
    _check_path(src)
    expected = _sha256(src)
    try:
        _check_path(dst)
    except FileNotFoundError:
        matches = False
    else:
        _protect(dst)
        matches = _sha256(dst) == expected
    if not matches:
        with tempfile.NamedTemporaryFile(dir=os.path.dirname(dst), delete=False) as tmp:
            staged = tmp.name
        try:
            shutil.copyfile(src, staged)
            if _sha256(staged) != expected:
                raise PermissionError(f"SHA-256 驗證失敗：{staged}")
            _set_staged_owner(staged)
            os.replace(staged, dst)
        finally:
            if os.path.exists(staged):
                os.unlink(staged)
    _check_path(dst)
    if _sha256(dst) != expected:
        raise PermissionError(f"SHA-256 驗證失敗：{dst}")


VIRTUAL_NIC_KEYWORDS = (
    "loopback",
    "virtualbox",
    "vmware",
    "hyper-v",
    "vethernet",
    "radmin",
    "tailscale",
    "zerotier",
    "hamachi",
    "wireguard",
    "wintun",
    "tap-windows",
    "openvpn",
    "npcap",
    "wan miniport",
    "teredo",
    "isatap",
    "bluetooth",
)


def is_user_admin() -> bool:
    """Return True if the current process has Windows Administrator privileges."""
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def format_speed(bytes_per_sec: float) -> str:
    """Format byte rate into human-readable KB/s or MB/s string."""
    if bytes_per_sec < 0:
        bytes_per_sec = 0.0
    kbps = bytes_per_sec / 1024.0
    if kbps >= 1024.0:
        return f"{kbps / 1024.0:.2f} MB/s"
    if kbps >= 100.0:
        return f"{kbps:.0f} KB/s"
    return f"{kbps:.1f} KB/s"


def format_bytes(num_bytes: int) -> str:
    """Format cumulative byte count into human-readable B / KB / MB / GB."""
    val = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.0f} {unit}" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{val:.1f} TB"


def extract_proto_and_local_port(packet) -> Tuple[int, int]:
    """Ultra-fast extraction of (protocol, local_port) from a pydivert Packet."""
    _, proto, port = _extract_proto_port_family(packet)
    return proto, port


def _extract_proto_port_family(packet) -> Tuple[int, int, int]:
    raw = packet._raw
    if not raw:
        return 0, 0, 0
    ver = raw[0] >> 4
    family = socket.AF_INET6 if ver == 6 else socket.AF_INET
    raw_len = len(raw)
    is_outbound = packet._direction == 0  # Direction.OUTBOUND == 0

    if raw_len >= 24:
        if ver == 4:
            ihl = (raw[0] & 0x0F) * 4
            if ihl < 20 or raw_len < ihl + 4:
                return family, 0, 0
            proto = raw[9]
            frag = ((raw[6] & 0x1F) << 8) | raw[7]
            if proto in (6, 17) and frag == 0:
                if is_outbound:
                    port = (raw[ihl] << 8) | raw[ihl + 1]
                else:
                    port = (raw[ihl + 2] << 8) | raw[ihl + 3]
                return family, proto, port
        elif ver == 6 and raw_len >= 44:
            proto = raw[6]
            if proto in (6, 17):
                if is_outbound:
                    port = (raw[40] << 8) | raw[41]
                else:
                    port = (raw[42] << 8) | raw[43]
                return family, proto, port

    if family != socket.AF_INET6 or raw_len < 44:
        return family, 0, 0
    # Fallback for IPv6 extension headers
    proto_val = packet.protocol[0]
    if proto_val not in (6, 17):
        return family, 0, 0
    port_val = packet.src_port if is_outbound else packet.dst_port
    return family, int(proto_val), int(port_val or 0)


@dataclass
class AppTrafficSnapshot:
    """Point-in-time traffic metrics for a single executable."""

    app_key: str
    dl_bytes_per_sec: float = 0.0
    ul_bytes_per_sec: float = 0.0
    total_dl_bytes: int = 0
    total_ul_bytes: int = 0
    dropped_packets: int = 0


class TrafficStatsTracker:
    """Thread-safe sliding-window (1.0s) bandwidth meter per application and system-wide."""

    BUCKETS_PER_SECOND = 10

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._samples = collections.defaultdict(lambda: collections.deque(maxlen=self.BUCKETS_PER_SECOND))
        self._totals = collections.defaultdict(lambda: [0, 0, 0])
        self._sys_samples = collections.deque(maxlen=self.BUCKETS_PER_SECOND)
        self._fallback_rates = None

    def set_fallback_rates(self, dl_bps, ul_bps, now=None):
        ts = time.monotonic() if now is None else now
        with self._lock:
            self._fallback_rates = (dl_bps, ul_bps, ts + 2.5)

    @staticmethod
    def _add(buckets, tick, dl, ul):
        if not buckets or buckets[-1][0] != tick:
            buckets.append([tick, 0, 0])
        buckets[-1][1] += dl
        buckets[-1][2] += ul

    def record_packet(self, app_key: str, byte_len: int, is_inbound: bool, now: Optional[float] = None) -> None:
        if byte_len <= 0:
            return
        dl = byte_len if is_inbound else 0
        ul = 0 if is_inbound else byte_len
        with self._lock:
            tick = int((time.monotonic() if now is None else now) * self.BUCKETS_PER_SECOND)
            self._add(self._sys_samples, tick, dl, ul)
            if app_key:
                self._add(self._samples[app_key], tick, dl, ul)
                tot = self._totals[app_key]
                tot[0] += dl
                tot[1] += ul

    def record_drop(self, app_key: str) -> None:
        if not app_key:
            return
        with self._lock:
            self._totals[app_key][2] += 1

    def get_snapshot(self, now: Optional[float] = None) -> Tuple[float, float, Dict[str, AppTrafficSnapshot]]:
        """Return (sys_dl_bps, sys_ul_bps, {app_key: AppTrafficSnapshot})."""
        ts = time.monotonic() if now is None else now
        tick = int(ts * self.BUCKETS_PER_SECOND)

        def rates(buckets):
            dl = ul = 0
            for t, down, up in buckets:
                if tick - self.BUCKETS_PER_SECOND < t <= tick:
                    dl += down
                    ul += up
            return float(dl), float(ul)

        with self._lock:
            if self._fallback_rates and ts < self._fallback_rates[2]:
                sys_dl, sys_ul, _ = self._fallback_rates
            else:
                sys_dl, sys_ul = rates(self._sys_samples)
            result = {
                key: AppTrafficSnapshot(key, *rates(self._samples.get(key, ())), *tot)
                for key, tot in self._totals.items()
            }

        return (sys_dl, sys_ul, result)


class VirtualTimePacer:
    """Smooth virtual-time packet pacer & rate limiter (GCRA / Token-Pacing with Tail-Drop).

    Why Virtual-Time Pacing instead of a strict fixed-size bucket:
    - Handles Windows RSC/LSO coalesced segments (up to 64 KB) cleanly even when the user sets
      a very small speed limit (e.g. 5 KB/s), never deadlocking large segments.
    - Paces packets smoothly within [0, max_queue_delay_sec] and drops packets exceeding the
      delay threshold so TCP congestion control (CUBIC/BBR) scales window size smoothly.
    """

    BURST_WINDOW_SEC = 0.05      # 50 ms burst allowance
    MAX_QUEUE_DELAY_SEC = 0.25   # 250 ms max buffer delay before tail-drop

    def __init__(
        self,
        send_callback: Callable[[object, str, int, bool], None],
        drop_callback: Optional[Callable[[str], None]] = None,
    ) -> None:
        self._send_cb = send_callback
        self._drop_cb = drop_callback
        self._cond = threading.Condition()
        # (app_key, is_inbound) -> next_send_monotonic_time
        self._next_time: Dict[Tuple[str, bool], float] = {}
        # Min-heap of (send_at, seq, packet, app_key, byte_len, is_inbound)
        self._heap: List[Tuple[float, int, object, str, int, bool]] = []
        self._seq = 0
        self._running = False
        self._worker: Optional[threading.Thread] = None

    def start(self) -> None:
        with self._cond:
            if self._running:
                return
            self._running = True
            self._worker = threading.Thread(target=self._run_loop, name="PacketPacerThread", daemon=True)
            self._worker.start()

    def stop(self, flush_remaining: bool = True) -> None:
        pending: List[Tuple[float, int, object, str, int, bool]] = []
        with self._cond:
            if not self._running:
                return
            self._running = False
            if flush_remaining:
                pending = list(self._heap)
            self._heap.clear()
            self._next_time.clear()
            self._cond.notify_all()
        if self._worker is not None:
            self._worker.join(timeout=1.5)
            self._worker = None
        pending.sort(key=lambda item: item[:2])
        for _, _, pkt, app_key, byte_len, is_inbound in pending:
            try:
                self._send_cb(pkt, app_key, byte_len, is_inbound)
            except Exception:
                pass

    def reset_flow_state(self, app_key: Optional[str] = None) -> None:
        """Reset virtual schedule when a rule's rate limit changes."""
        with self._cond:
            if app_key is None:
                self._next_time.clear()
            else:
                self._next_time.pop((app_key, True), None)
                self._next_time.pop((app_key, False), None)

    def submit(
        self,
        packet: object,
        byte_len: int,
        app_key: str,
        is_inbound: bool,
        rate_bytes_per_sec: float,
        block_all: bool = False,
        now: Optional[float] = None,
    ) -> str:
        """Process an intercepted packet.

        Returns one of: "sent", "queued", "dropped".
        """
        if block_all:
            if self._drop_cb:
                self._drop_cb(app_key)
            return "dropped"

        if rate_bytes_per_sec <= 0:
            self._send_cb(packet, app_key, byte_len, is_inbound)
            return "sent"

        ts = time.monotonic() if now is None else now
        bucket_key = (app_key, is_inbound)
        pkt_duration = float(max(1, byte_len)) / rate_bytes_per_sec

        send_immediately = False
        with self._cond:
            prev_next = self._next_time.get(bucket_key, ts - self.BURST_WINDOW_SEC)
            min_floor = ts - self.BURST_WINDOW_SEC
            if prev_next < min_floor:
                prev_next = min_floor

            send_at = ts if prev_next <= ts else prev_next
            queue_delay = send_at - ts

            if queue_delay > self.MAX_QUEUE_DELAY_SEC:
                # Tail-drop excess packet so TCP congestion control adapts smoothly
                if self._drop_cb:
                    self._drop_cb(app_key)
                return "dropped"

            # Commit virtual finish time
            self._next_time[bucket_key] = prev_next + pkt_duration

            if send_at <= ts + 0.0005 or not self._running:
                send_immediately = True
            else:
                self._seq += 1
                heapq.heappush(self._heap, (send_at, self._seq, packet, app_key, byte_len, is_inbound))
                if self._heap[0][1] == self._seq:
                    self._cond.notify()

        if send_immediately:
            self._send_cb(packet, app_key, byte_len, is_inbound)
            return "sent"
        return "queued"

    def _run_loop(self) -> None:
        while True:
            to_send: List[Tuple[object, str, int, bool]] = []
            with self._cond:
                while self._running and not self._heap:
                    self._cond.wait(timeout=0.2)
                if not self._running:
                    return

                now = time.monotonic()
                while self._heap and self._heap[0][0] <= now + 0.0005:
                    _, _, pkt, app_key, byte_len, is_inbound = heapq.heappop(self._heap)
                    to_send.append((pkt, app_key, byte_len, is_inbound))

                if not to_send and self._heap:
                    wait_sec = max(0.001, min(0.1, self._heap[0][0] - now))
                    self._cond.wait(timeout=wait_sec)
                    continue

            for pkt, app_key, byte_len, is_inbound in to_send:
                try:
                    self._send_cb(pkt, app_key, byte_len, is_inbound)
                except Exception:
                    pass


class NetworkLimiterEngine:
    """High-level controller orchestrating WinDivert FLOW tracking, monitoring, and packet shaping."""

    WINDIVERT_SHUTDOWN_BOTH = 0x3

    def __init__(self) -> None:
        self.mapper = PortProcessMapper()
        self.stats = TrafficStatsTracker()
        self._rules_lock = threading.RLock()
        self._rules: Dict[str, AppRule] = {}
        self._global_enabled: bool = True

        self._send_lock = threading.Lock()
        self._active_net_divert = None
        self._flow_divert = None
        self._running = False
        self._driver_active = False
        self._shaping_active = False
        self._last_error: str = ""

        self._pacer = VirtualTimePacer(
            send_callback=self._inject_and_record,
            drop_callback=self.stats.record_drop,
        )

        self._scanner_stop = threading.Event()
        self._mode_event = threading.Event()
        self._threads: List[threading.Thread] = []

    @property
    def is_admin(self) -> bool:
        return is_user_admin()

    @property
    def driver_active(self) -> bool:
        return self._driver_active

    @property
    def shaping_active(self) -> bool:
        return self._shaping_active

    @property
    def last_error(self) -> str:
        return self._last_error

    def sync_rules(self, rules: List[AppRule], global_enabled: bool) -> None:
        """Apply updated rule list and global switch immediately."""
        new_map: Dict[str, AppRule] = {}
        for r in rules:
            key = normalize_app_key(r.app_key)
            new_map[key] = r

        with self._rules_lock:
            self._rules = new_map
            self._global_enabled = bool(global_enabled)

        self._pacer.reset_flow_state()
        self._mode_event.set()

    def _has_active_shaping_rules(self) -> bool:
        with self._rules_lock:
            if not self._global_enabled:
                return False
            return any(r.has_active_constraint for r in self._rules.values())

    def _match_rule(self, app_key: str, exe_path: str) -> Optional[AppRule]:
        if not app_key:
            return None
        with self._rules_lock:
            if not self._global_enabled:
                return None
            rule = self._rules.get(app_key)
            if rule is None or not rule.enabled:
                return None
            if rule.match_full_path:
                if not rule.exe_path or not exe_path:
                    return None
                if not os.path.isabs(rule.exe_path) or not os.path.isabs(exe_path):
                    return None
                if os.path.normcase(os.path.normpath(rule.exe_path)) != os.path.normcase(os.path.normpath(exe_path)):
                    return None
            return rule

    def start(self) -> bool:
        """Start background socket scanner and (if Administrator) WinDivert kernel handles."""
        if self._flow_divert is not None:
            # NETWORK has its own automatic retry loop.
            return self._driver_active

        if not self._threads:
            self._scanner_stop.clear()
            scanner = threading.Thread(target=self._socket_refresh_loop, name="SocketMapperRefresh", daemon=True)
            scanner.start()
            self._threads.append(scanner)

        if not self.is_admin:
            self._driver_active = False
            self._last_error = "需要系統管理員權限才能載入 WinDivert 封包限速核心"
            return False

        try:
            self._prepare_stable_windivert_files()
            import pydivert
            from pydivert.consts import Flag, Layer

            # Test opening Flow layer handle first to confirm WinDivert driver works
            flow_w = pydivert.WinDivert("true", layer=Layer.FLOW, flags=Flag.SNIFF | Flag.RECV_ONLY)
            flow_w.open()
            self._running = True
            self._flow_divert = flow_w
            self._driver_active = True
            self._last_error = ""
        except Exception as exc:
            self._driver_active = False
            self._last_error = f"無法啟動 WinDivert 驅動: {exc}"
            logger.warning("WinDivert startup failed: %s", exc)
            return False

        flow_thread = threading.Thread(target=self._flow_listener_loop, name="WinDivertFlowThread", daemon=True)
        net_thread = threading.Thread(target=self._network_supervisor_loop, name="WinDivertNetSupervisor", daemon=True)
        flow_thread.start()
        net_thread.start()
        self._threads.extend([flow_thread, net_thread])
        return True

    def stop(self) -> None:
        """Cleanly shut down pacer and WinDivert handles so system traffic is never stranded."""
        if not self._threads:
            return
        self._scanner_stop.set()
        self._running = False
        self._mode_event.set()

        # Supervisor owns pacer flush and NETWORK close, including during stop.
        self._shutdown_and_close_handle(self._flow_divert)
        self._flow_divert = None
        self._driver_active = False

        for t in self._threads:
            t.join(timeout=3.0)
            if t.is_alive():
                logger.warning("Thread still running after 3s: %s", t.name)
        self._threads.clear()
        self._driver_active = False

    @staticmethod
    def _prepare_stable_windivert_files() -> None:
        """Publish the driver path only after both protected files verify."""
        meipass = getattr(sys, "_MEIPASS", None)
        if not meipass:
            return
        src = os.path.join(meipass, "pydivert", "windivert_dll")
        dst = protected_directory("ProgramData", "Driver")
        for name in ("WinDivert64.dll", "WinDivert64.sys"):
            install_verified(os.path.join(src, name), os.path.join(dst, name))
        import pydivert.windivert_dll as wd_dll
        wd_dll.DLL_PATH = os.path.join(dst, "WinDivert64.dll")

    @classmethod
    def _shutdown_and_close_handle(cls, handle_obj) -> None:
        if handle_obj is None:
            return
        try:
            from pydivert import windivert_dll

            raw_handle = getattr(handle_obj, "_handle", None)
            if raw_handle:
                try:
                    windivert_dll.WinDivertShutdown(raw_handle, cls.WINDIVERT_SHUTDOWN_BOTH)
                except Exception:
                    pass
        except Exception:
            pass
        try:
            if getattr(handle_obj, "is_open", False):
                handle_obj.close()
        except Exception:
            pass

    def _socket_refresh_loop(self) -> None:
        self.mapper.refresh_from_system()
        prev_nic_counters: Dict[str, Tuple[int, int]] = {}
        sample_ts = None
        prev_ts = time.monotonic()
        ticks = 0

        while not self._scanner_stop.wait(0.5):

            now = time.monotonic()
            # Fallback system-wide live speed sampling via OS NIC counters when WinDivert is not active
            if not self._driver_active:
                try:
                    stats_map = psutil.net_if_stats()
                    io_map = psutil.net_io_counters(pernic=True)
                    up_nics = [
                        name
                        for name, st in stats_map.items()
                        if st.isup and name in io_map and "loopback" not in name.lower()
                    ]
                    physical_nics = [
                        name
                        for name in up_nics
                        if not any(kw in name.lower() for kw in VIRTUAL_NIC_KEYWORDS)
                    ]
                    chosen = set(physical_nics if physical_nics else up_nics)

                    delta_dl = 0
                    delta_ul = 0
                    for name, cnt in io_map.items():
                        prev = prev_nic_counters.get(name)
                        if prev is not None and name in chosen:
                            if cnt.bytes_recv >= prev[0] and cnt.bytes_sent >= prev[1]:
                                delta_dl += cnt.bytes_recv - prev[0]
                                delta_ul += cnt.bytes_sent - prev[1]
                    prev_nic_counters = {name: (cnt.bytes_recv, cnt.bytes_sent)
                                         for name, cnt in io_map.items()}
                    if sample_ts is not None and now > sample_ts:
                        elapsed = now - sample_ts
                        self.stats.set_fallback_rates(delta_dl / elapsed, delta_ul / elapsed, now)
                    sample_ts = now
                except Exception:
                    pass
            else:
                prev_nic_counters.clear()
                sample_ts = None

            ticks += 1
            if ticks >= 4 or (now - prev_ts) >= 2.0:
                ticks = 0
                prev_ts = now
                self.mapper.refresh_from_system()

    def _flow_listener_loop(self) -> None:
        w = self._flow_divert
        if w is None:
            return
        while self._running and w.is_open:
            try:
                pkt = w.recv()
                flow = pkt.wd_addr.u.Flow
                event = getattr(pkt.event, "value", pkt.event)
                if event not in (1, 2):  # FLOW_ESTABLISHED / FLOW_DELETED
                    continue
                deleted = event == 2
                remote = getattr(flow, "RemoteAddr", None)
                addr = getattr(flow, "remote_addr", "") or getattr(flow, "dst_addr", "")
                if remote is not None:
                    addr = remote if isinstance(remote, str) else bytes(remote).hex()
                port = getattr(flow, "RemotePort", 0) or getattr(flow, "remote_port", 0) or getattr(flow, "dst_port", 0)
                for attr in ("remote", "dst"):
                    try:
                        addr = addr or getattr(pkt, attr + "_addr", "")
                        port = port or getattr(pkt, attr + "_port", 0)
                    except (AttributeError, ValueError, IndexError, TypeError):
                        continue
                self.mapper.register_flow_event(
                    remote_addr=str(addr or ""),
                    remote_port=int(port or 0),
                    protocol=int(flow.Protocol),
                    local_port=int(flow.LocalPort),
                    pid=int(flow.ProcessId),
                    deleted=deleted,
                    family=socket.AF_INET6 if getattr(pkt.wd_addr, "IPv6", False) else socket.AF_INET,
                )
            except OSError:
                if not self._running:
                    break
                time.sleep(0.05)
            except Exception:
                if not self._running:
                    break
                time.sleep(0.05)

    def _network_supervisor_loop(self) -> None:
        """Dynamically switch between zero-impact SNIFF mode and active DIVERT shaping mode."""
        import pydivert
        from pydivert.consts import Flag, Layer, Param

        net_filter = "!loopback and (tcp or udp)"

        while self._running:
            want_shaping = self._has_active_shaping_rules()
            flags = Flag.DEFAULT if want_shaping else (Flag.SNIFF | Flag.RECV_ONLY)

            w = None
            watcher = None
            try:
                w = pydivert.WinDivert(net_filter, layer=Layer.NETWORK, priority=0, flags=flags)
                w.open()
                try:
                    w.set_param(Param.QUEUE_LEN, 4096)
                    w.set_param(Param.QUEUE_SIZE, 8388608)  # 8 MB kernel queue
                except Exception:
                    pass

                if not self._running:
                    break
                self._driver_active = True
                self._last_error = ""
                if want_shaping:
                    self._pacer.start()
                self._active_net_divert = w
                self._shaping_active = want_shaping
                self._mode_event.clear()

                # Watcher helper wakes recv() if mode needs to flip between SNIFF and DEFAULT
                watcher = threading.Thread(
                    target=self._watch_mode_transition,
                    args=(w, want_shaping),
                    daemon=True,
                )
                watcher.start()

                if want_shaping:
                    self._run_shaping_recv_loop(w)
                else:
                    self._run_sniff_recv_loop(w)

            except Exception as exc:
                if self._running:
                    self._last_error = f"WinDivert NETWORK: {exc}"
                    self._driver_active = False
                    logger.warning("Network loop error: %s", exc)
                    time.sleep(0.25)
            finally:
                if want_shaping:
                    self._pacer.stop(flush_remaining=True)
                if self._active_net_divert is w:
                    self._active_net_divert = None
                if watcher is not None and watcher.ident is not None:
                    self._mode_event.set()
                    watcher.join()
                self._shutdown_and_close_handle(w)
                self._shaping_active = False

    @staticmethod
    def _interrupt_recv(handle):
        try:
            from pydivert import windivert_dll
            # Shut down receive only. Queued sends must remain possible.
            windivert_dll.WinDivertShutdown(handle._handle, 1)
        except Exception:
            handle.close()

    def _watch_mode_transition(self, handle_obj, current_shaping: bool) -> None:
        while self._active_net_divert is handle_obj and handle_obj.is_open:
            self._mode_event.wait(timeout=0.2)
            self._mode_event.clear()
            if self._active_net_divert is not handle_obj:
                return
            if not self._running or self._has_active_shaping_rules() != current_shaping:
                self._interrupt_recv(handle_obj)
                return

    def _run_sniff_recv_loop(self, w) -> None:
        """Passive monitoring mode: packets are NOT diverted, zero latency impact."""
        while self._running and w.is_open:
            try:
                pkt = w.recv()
            except OSError:
                break
            byte_len = len(pkt._raw)
            is_inbound = pkt._direction == 1
            family, proto, lport = _extract_proto_port_family(pkt)
            app_key, _ = self.mapper.lookup(proto, lport, family) if lport else ("", "")
            self.stats.record_packet(app_key, byte_len, is_inbound)

    def _run_shaping_recv_loop(self, w) -> None:
        """Active packet shaping mode: throttles matched apps and immediately forwards everything else."""
        while self._running and w.is_open:
            try:
                pkt = w.recv()
            except OSError:
                break

            byte_len = len(pkt._raw)
            is_inbound = pkt._direction == 1
            family, proto, lport = _extract_proto_port_family(pkt)
            app_key, exe_path = self.mapper.lookup(proto, lport, family) if lport else ("", "")

            rule = self._match_rule(app_key, exe_path) if app_key else None
            if rule is None:
                self._inject_and_record(pkt, app_key, byte_len, is_inbound)
                continue

            rate = rule.dl_bytes_per_sec if is_inbound else rule.ul_bytes_per_sec
            self._pacer.submit(
                packet=pkt,
                byte_len=byte_len,
                app_key=app_key,
                is_inbound=is_inbound,
                rate_bytes_per_sec=rate,
                block_all=rule.block_all,
            )

    def _inject_and_record(self, packet, app_key: str, byte_len: int, is_inbound: bool) -> None:
        w = self._active_net_divert
        if w is None or not getattr(w, "is_open", False):
            return
        with self._send_lock:
            try:
                w.send(packet, recalculate_checksum=False)
            except OSError:
                return
        self.stats.record_packet(app_key, byte_len, is_inbound)
