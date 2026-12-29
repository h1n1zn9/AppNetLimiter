"""Unit tests for rate-limiting accuracy, large RSC packets, stats tracker, config, and packet parser."""

from __future__ import annotations

import os
import struct
import sys
import tempfile
from unittest.mock import patch
from pathlib import Path
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app_icon import create_app_image, ensure_ico_file
from config_store import AppRule, ConfigStore, normalize_app_key
from deskband_manager import (
    DeskBandIpcPoller,
    get_bundled_deskband_dll,
    publish_telemetry,
)
from limiter_engine import (
    TrafficStatsTracker,
    VirtualTimePacer,
    extract_proto_and_local_port,
    format_bytes,
    format_speed,
)
from process_scanner import PortProcessMapper, list_running_applications


class DummyPacket:
    def __init__(self, raw: bytes, direction: int = 0) -> None:
        self._raw = bytearray(raw)
        self._direction = direction  # 0 = OUTBOUND, 1 = INBOUND


def make_ipv4_tcp_packet(src_port: int, dst_port: int, payload_len: int = 100, direction: int = 0) -> DummyPacket:
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + 20 + payload_len,
        1234,
        0,
        64,
        6,  # TCP
        0,
        b"\xc0\xa8\x01\x02",
        b"\x08\x08\x08\x08",
    )
    tcp_hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, 1, 1, 0x50, 0x10, 8192, 0, 0)
    return DummyPacket(ip_hdr + tcp_hdr + (b"x" * payload_len), direction=direction)


class TestAppNetLimiter(unittest.TestCase):
    def test_packet_port_extraction_inbound_and_outbound(self) -> None:
        out_pkt = make_ipv4_tcp_packet(54321, 443, direction=0)
        self.assertEqual(extract_proto_and_local_port(out_pkt), (6, 54321))

        in_pkt = make_ipv4_tcp_packet(443, 54321, direction=1)
        self.assertEqual(extract_proto_and_local_port(in_pkt), (6, 54321))

    def test_virtual_time_pacer_throttles_to_target_bandwidth(self) -> None:
        sent_bytes = []
        dropped = []

        pacer = VirtualTimePacer(
            send_callback=lambda pkt, app, blen, inb: sent_bytes.append(blen),
            drop_callback=lambda app: dropped.append(app),
        )
        # Inject one burst at a fixed instant, then advance exactly one second.
        # Without a worker submit sends accepted packets synchronously.
        def burst(now):
            return sum(pacer.submit(object(), 1024, "chrome.exe", True, 102400, now=now)
                       == "sent" for _ in range(200))

        self.assertIn(burst(10), (30, 31))
        self.assertTrue(dropped)
        # Keep demand continuous through the intervening second.
        before = len(sent_bytes)
        for tick in range(1, 101):
            burst(10 + tick / 100)
        self.assertAlmostEqual(len(sent_bytes) - before, 100, delta=1)

    def test_large_rsc_packet_does_not_deadlock_low_limit(self) -> None:
        sent = []
        pacer = VirtualTimePacer(send_callback=lambda pkt, app, blen, inb: sent.append(blen))
        # Even at 5 KB/s limit, a 32 KB coalesced segment must pass on initial arrival!
        res = pacer.submit(
            packet=object(),
            byte_len=32768,
            app_key="steam.exe",
            is_inbound=True,
            rate_bytes_per_sec=5 * 1024.0,
        )
        self.assertEqual(res, "sent")
        self.assertEqual(sent, [32768])

    def test_block_all_drops_immediately(self) -> None:
        sent = []
        drops = []
        pacer = VirtualTimePacer(
            send_callback=lambda pkt, app, blen, inb: sent.append(blen),
            drop_callback=lambda app: drops.append(app),
        )
        res = pacer.submit(object(), 1200, "discord.exe", False, 0.0, block_all=True)
        self.assertEqual(res, "dropped")
        self.assertEqual(sent, [])
        self.assertEqual(len(drops), 1)

    def test_traffic_stats_tracker(self) -> None:
        tracker = TrafficStatsTracker()
        t0 = 100.0
        tracker.record_packet("chrome.exe", 51200, is_inbound=True, now=t0 + 0.2)
        tracker.record_packet("chrome.exe", 10240, is_inbound=False, now=t0 + 0.5)
        tracker.record_drop("chrome.exe")

        sys_dl, sys_ul, snaps = tracker.get_snapshot(now=t0 + 0.8)
        self.assertAlmostEqual(sys_dl, 51200.0)
        self.assertAlmostEqual(sys_ul, 10240.0)
        self.assertEqual(snaps["chrome.exe"].dropped_packets, 1)

        # After 2 seconds, instantaneous speed returns to 0 while cumulative totals remain
        sys_dl2, _, snaps2 = tracker.get_snapshot(now=t0 + 2.5)
        self.assertEqual(sys_dl2, 0.0)
        self.assertEqual(snaps2["chrome.exe"].total_dl_bytes, 51200)

    def test_config_persistence_and_icons(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            cfg_path = os.path.join(tmp, "rules.json")
            store = ConfigStore(cfg_path)
            store.upsert_rule(
                AppRule(app_key="Spotify", display_name="Spotify", dl_limit_kbps=256, ul_limit_kbps=64)
            )
            store2 = ConfigStore(cfg_path)
            rule = store2.get_rule("spotify.exe")
            self.assertIsNotNone(rule)
            self.assertEqual(rule.dl_limit_kbps, 256)
            self.assertEqual(normalize_app_key("C:\\Apps\\Game.EXE"), "game.exe")

            ico_path = ensure_ico_file(os.path.join(tmp, "icon.ico"))
            self.assertTrue(os.path.isfile(ico_path))
            for state in ("active", "idle", "paused", "unprivileged"):
                im = create_app_image(48, state=state)
                self.assertEqual(im.size, (48, 48))

    def test_process_scanner_and_formatters(self) -> None:
        with patch("process_scanner.psutil.net_connections", return_value=[]), \
             patch("process_scanner.psutil.process_iter", return_value=[]):
            self.assertEqual(list_running_applications(), [])
            PortProcessMapper().refresh_from_system()
        self.assertIn("KB/s", format_speed(50 * 1024))
        self.assertIn("MB/s", format_speed(2 * 1024 * 1024))
        self.assertEqual(format_bytes(1536), "1.5 KB")

    def test_deskband_dll_and_telemetry_bridge(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp, \
             patch("deskband_manager.get_shared_ipc_dir", return_value=tmp), \
             patch("deskband_manager.is_deskband_registered", return_value=True), \
             patch("deskband_manager.os.replace", wraps=os.replace) as replace, \
             patch("deskband_manager.time.time", return_value=100) as clock:
            self.assertTrue(os.path.isfile(get_bundled_deskband_dll()))
            path = Path(tmp) / "test.txt"
            args = ("active", 1, True, "500 KB/s", "64 KB/s", [AppRule("chrome.exe", "Chrome", dl_limit_kbps=500)])
            publish_telemetry(*args, telemetry_path=path)
            clock.return_value += 1
            publish_telemetry(*args, telemetry_path=path)
            replace.assert_called_once_with(str(path) + ".tmp", str(path))
            self.assertIn("chrome.exe", path.read_text(encoding="utf8"))
            clock.return_value += 2
            publish_telemetry(*args, telemetry_path=path)
            self.assertEqual(replace.call_count, 2)
            self.assertIsNone(DeskBandIpcPoller().poll_command())


if __name__ == "__main__":
    unittest.main()
