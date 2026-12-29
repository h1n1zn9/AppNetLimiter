import socket
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import deskband_manager as desk
import limiter_engine as engine
from config_store import AppRule, ConfigStore
from process_scanner import PortProcessMapper


with patch.dict(sys.modules, customtkinter=SimpleNamespace(CTk=object, CTkToplevel=object), pystray=Mock()):
    import gui


class OptimizationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_flush_order(self):
        sent = []
        pacer = engine.VirtualTimePacer(lambda pkt, *_: sent.append(pkt))
        pacer._running = True
        pacer._heap = [(t, seq, seq, "", 1, True)
                       for t, seq in [(1, 4), (3, 1), (2, 3), (3, 2), (3, 5), (2, 6)]]
        pacer.stop(flush_remaining=True)
        self.assertEqual(sent, [4, 3, 6, 1, 2, 5])

    def test_packet_headers(self):
        packet = SimpleNamespace(_raw=b"", _direction=0)
        self.assertEqual(engine._extract_proto_port_family(packet), (0, 0, 0))
        packet._raw = raw = bytearray(24)
        raw[0], raw[9], raw[20:22] = 0x44, 6, b"\x01\x02"
        self.assertEqual(engine.extract_proto_and_local_port(packet), (0, 0))
        raw[0] = 0x45
        self.assertEqual(engine._extract_proto_port_family(packet), (socket.AF_INET, 6, 258))
        packet._direction = 1
        packet._raw = raw = bytearray(44)
        raw[0], raw[6], raw[42:] = 0x60, 17, b"\x00\x35"
        self.assertEqual(engine._extract_proto_port_family(packet), (socket.AF_INET6, 17, 53))

    def test_fallback_expiry(self):
        stats = engine.TrafficStatsTracker()
        stats.set_fallback_rates(123.5, 45.25, now=10)
        stats.record_packet("a", 80, True, now=12)
        dl, ul, apps = stats.get_snapshot(now=12.49)
        self.assertEqual((dl, ul), (123.5, 45.25))
        self.assertEqual(apps["a"].dl_bytes_per_sec, 80)
        self.assertEqual(stats.get_snapshot(now=12.5)[:2], (80, 0))

    def test_negative_pid_cache(self):
        mapper = PortProcessMapper()
        proc = Mock()
        proc.name.return_value = "Valid.exe"
        proc.exe.side_effect = OSError
        with patch("process_scanner.time.monotonic", side_effect=[1, 5, 6]), \
             patch("process_scanner.psutil.Process", side_effect=[OSError(), proc]) as lookup:
            self.assertEqual(mapper.resolve_pid(42), ("", ""))
            self.assertEqual(mapper.resolve_pid(42), ("", ""))
            lookup.assert_called_once_with(42)
            self.assertEqual(mapper.resolve_pid(42), ("valid.exe", ""))

    def test_config_bom_rename_and_cleanup(self):
        path = self.root / "cfg.json"
        path.write_text('{"settings":{"global_enabled":false}}', encoding="utf-8-sig")
        store = ConfigStore(path)
        self.assertFalse(store.settings.global_enabled)
        store.upsert_rule(AppRule("a.exe", "A"))
        store.upsert_rule(AppRule("b.exe", "B"), original_key="A.EXE")
        self.assertEqual([r.app_key for r in store.list_rules()], ["b.exe"])
        for target in ("config_store.os.replace", "config_store.os.fsync"):
            with patch(target, side_effect=OSError), self.assertRaises(OSError):
                store.save()
            self.assertFalse((self.root / "cfg.json.tmp").exists())

    def test_identical_dll(self):
        for name in ("src.dll", "dst.dll"):
            (self.root / name).write_bytes(b"same")
            (self.root / (name + ".fullname")).write_bytes(b"name")
        dst = str(self.root / "dst.dll")
        with patch.object(desk, "get_deployed_deskband_dll", return_value=dst), \
             patch.object(desk.shutil, "copy2") as copy, patch.object(desk.os, "replace") as rotate:
            self.assertEqual(desk.deploy_deskband_dll(str(self.root / "src.dll")), dst)
            copy.assert_not_called()
            rotate.assert_not_called()

    def test_command_stat_cache(self):
        path = self.root / "ipc_cmd.txt"
        with patch.object(desk, "get_shared_ipc_dir", return_value=str(self.root)):
            poller = desk.DeskBandIpcPoller()
        path.write_text("SHOW|1")
        self.assertEqual(poller.poll_command(), "SHOW")
        with patch("builtins.open") as read:
            self.assertIsNone(poller.poll_command())
            read.assert_not_called()
        path.unlink()
        self.assertEqual(poller._read_raw(), "")
        path.write_text("TOGGLE_GLOBAL|2")
        self.assertEqual(poller.poll_command(), "TOGGLE_GLOBAL")

    def test_telemetry_cache_and_cleanup(self):
        args = ("idle", 0, True, "0", "0", [])
        path = self.root / "telemetry.txt"
        with patch.object(desk, "get_shared_ipc_dir", return_value=str(self.root)), \
             patch.object(desk.time, "time", return_value=100):
            desk.publish_telemetry(*args)
            with patch("builtins.open") as io:
                desk.publish_telemetry(*args)
                io.assert_not_called()
            desk.clear_telemetry()
            with patch.object(desk.os, "replace", side_effect=OSError):
                desk.publish_telemetry(*args)
            self.assertFalse((self.root / "telemetry.txt.tmp").exists())
            desk.publish_telemetry(*args)
            self.assertTrue(path.exists())
            desk.clear_telemetry()

    def test_nic_irregular_sampling(self):
        worker = Mock(_driver_active=False)
        worker._scanner_stop.wait.side_effect = [False, False, False, True]
        samples = [{"Ethernet": SimpleNamespace(bytes_recv=n, bytes_sent=n // 2)}
                   for n in (100, 350, 1100)]
        with patch.object(engine.time, "monotonic", side_effect=[0, 0.5, 0.75, 1.5]), \
             patch.object(engine.psutil, "net_if_stats", return_value={"Ethernet": SimpleNamespace(isup=True)}), \
             patch.object(engine.psutil, "net_io_counters", side_effect=samples):
            engine.NetworkLimiterEngine._socket_refresh_loop(worker)
        self.assertEqual([call.args for call in worker.stats.set_fallback_rates.call_args_list],
                         [(1000, 500, 0.75), (1000, 500, 1.5)])

    def test_hidden_refresh(self):
        ui = Mock(_last_tray_state="idle", _last_tip=None)
        ui.state.return_value = "withdrawn"
        ui.engine.stats.get_snapshot.return_value = (10, 20, {})
        ui.store.list_rules.return_value = []
        ui._state_for_rules.return_value = ("idle", 0)
        with patch.object(gui, "publish_telemetry") as publish:
            gui.AppNetLimiterGUI._refresh_metrics(ui)
            ui.store.list_rules.assert_called_once()
            ui._update_main_metrics.assert_not_called()
            publish.assert_called_once()
            ui._overlay.update_metrics.assert_called_once_with(10, 20, 0, "idle")
            self.assertTrue(ui._tray_icon.title)
            ui.state.return_value = "normal"
            gui.AppNetLimiterGUI._refresh_metrics(ui)
            ui._update_main_metrics.assert_called_once()
            ui.after.assert_not_called()

    def test_quit_from_queue_does_not_reschedule(self):
        ui = Mock(_quitting=False, _wake_event_handle=None, _ipc_tick=0)
        ui._ui_queue.get_nowait.side_effect = [lambda: setattr(ui, "_quitting", True), gui.queue.Empty]
        gui.AppNetLimiterGUI._drain_ui_queue(ui)
        ui.after.assert_not_called()
