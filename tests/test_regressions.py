import json
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import Mock, patch

import main
from config_store import AppRule, ConfigStore
from limiter_engine import NetworkLimiterEngine, TrafficStatsTracker
from process_scanner import PortProcessMapper

with patch.dict(sys.modules, customtkinter=NS(CTk=object, CTkToplevel=object), pystray=Mock()):
    import gui


class RegressionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "config.json"

    def test_flow_identity_and_expiry(self):
        mapper = PortProcessMapper()
        mapper.resolve_pid = lambda pid: (str(pid), "")
        with patch("process_scanner.time.monotonic", return_value=0) as clock:
            mapper.register_flow_event(6, 80, 11)
            mapper.register_flow_event(6, 80, 11, deleted=True)
            self.assertEqual(mapper.lookup(6, 80), ("", ""))
            mapper.register_flow_event(6, 80, 12)
            mapper.register_flow_event(6, 80, 13, family=socket.AF_INET6)
            mapper.register_flow_event(6, 80, 11, deleted=True)
            mapper.register_flow_event(6, 80, deleted=True)
            self.assertEqual(mapper.lookup(6, 80)[0], "12")
            self.assertEqual(mapper.lookup(6, 80, socket.AF_INET6)[0], "13")
            clock.return_value = 21
            self.assertEqual(mapper.lookup(6, 80)[0], "12")
            mapper.register_flow_event(6, 80, 12, deleted=True)
            mapper.register_flow_event(6, 80, 13, deleted=True, family=socket.AF_INET6)
            self.assertEqual(mapper.lookup(6, 80), ("", ""))
            with patch("process_scanner.psutil.net_connections", return_value=[]):
                mapper.refresh_from_system()
            self.assertFalse(mapper._port_map)

    def test_unresolved_new_pid_invalidates_previous_owner(self):
        mapper = PortProcessMapper()
        mapper.resolve_pid = Mock(side_effect=[("old.exe", ""), ("", "")])
        mapper.register_flow_event(17, 5000, 42)
        mapper.register_flow_event(17, 5000, 43)
        self.assertEqual(mapper.lookup(17, 5000), ("", ""))

    def test_background_scan_queues_ui_update(self):
        ui = Mock(_scan_pending=False)
        with patch.object(gui, "list_running_applications", return_value=["app"]) as scan, \
             patch.object(gui.threading, "Thread") as thread:
            gui.AppNetLimiterGUI._refresh_active_apps_panel(ui)
            gui.AppNetLimiterGUI._refresh_active_apps_panel(ui)
            thread.assert_called_once()
            self.assertTrue(thread.call_args.kwargs["daemon"])
            scan.assert_not_called()
            thread.call_args.kwargs["target"]()
            ui._apply_active_apps.assert_not_called()
            ui._enqueue_ui.call_args.args[0]()
            ui._apply_active_apps.assert_called_once_with(["app"])

    def test_config_recovery(self):
        self.path.write_bytes(b"{")
        cfg = ConfigStore(self.path)
        self.assertTrue(cfg.load_warning)
        self.assertEqual(self.path.read_bytes(), b"{")
        bak = Path(str(self.path) + ".bak")
        self.assertEqual(bak.read_bytes(), b"{")
        good = dict(app_key="good", display_name="Good")
        bad = [dict(good, app_key="bad", dl_limit_kbps=x)
               for x in ("abc", -1, True, float("nan"), float("inf"))]
        self.path.write_text(json.dumps(dict(settings=dict(global_enabled="false", close_to_tray=False),
                                             rules=[good, None, *bad])))
        cfg.load()
        self.assertEqual(len(cfg.load_errors), 7)
        self.assertTrue(cfg.settings.global_enabled)
        self.assertFalse(cfg.settings.close_to_tray)
        self.assertEqual([r.app_key for r in cfg.list_rules()], ["good.exe"])
        self.assertEqual(bak.read_bytes(), b"{")
        cfg.save()
        cfg.load()
        self.assertFalse(cfg.load_warning)

    def test_editor_rename_and_collision(self):
        cfg = ConfigStore(self.path)
        old = cfg.upsert_rule(AppRule("old", "Old"))
        cfg.upsert_rule(AppRule("new", "New"))
        dialog = Mock(_existing=old, master=NS(store=cfg))
        dialog._parse_rate.return_value = 0
        dialog.app_entry.get.return_value = "new"
        dialog.path_var.get.return_value = False
        dialog.block_var.get.return_value = False
        dialog._selected_exe_path = ""
        dialog._on_save = lambda rule: cfg.upsert_rule(rule, old.app_key)
        with patch.object(gui.messagebox, "askyesno", side_effect=[False, True, False]) as ask:
            gui.RuleEditorDialog._submit(dialog)
            self.assertEqual(len(cfg.list_rules()), 2)
            gui.RuleEditorDialog._submit(dialog)
            self.assertEqual([r.app_key for r in ConfigStore(self.path).list_rules()], ["new.exe"])
            dialog._existing = None
            gui.RuleEditorDialog._submit(dialog)
            self.assertEqual(ask.call_count, 3)

    def test_full_path(self):
        engine = NetworkLimiterEngine()
        rule = AppRule("x.exe", "X", "C:/A/x.exe", True)
        engine.sync_rules([rule], True)
        for path in ("", None, "C:/B/x.exe"):
            self.assertIsNone(engine._match_rule("x.exe", path))
        self.assertIs(engine._match_rule("x.exe", "c:/a/./X.exe"), rule)

    def test_bounded_stats(self):
        stats = TrafficStatsTracker()
        for i in range(100000):
            stats.record_packet("x", 3, True, now=i / 50000)
        stats.record_packet("x", 10, False, now=1.99)
        stats.record_drop("x")
        self.assertLessEqual(len(stats._sys_samples), 10)
        self.assertLessEqual(len(stats._samples["x"]), 10)
        self.assertEqual(stats.get_snapshot(1.99)[:2], (150000, 10))
        self.assertEqual(stats.get_snapshot(2.5)[:2], (60000, 10))
        dl, ul, apps = stats.get_snapshot(3)
        self.assertEqual((dl, ul), (0, 0))
        self.assertEqual((apps["x"].total_dl_bytes, apps["x"].total_ul_bytes, apps["x"].dropped_packets),
                         (300000, 10, 1))

    @patch("limiter_engine.is_user_admin", return_value=True)
    def test_driver_retry(self, admin):
        engine = NetworkLimiterEngine()
        driver = Mock()
        driver.WinDivert.return_value.open.side_effect = [OSError("offline"), None, None]
        modules = {"pydivert": driver, "pydivert.consts": NS(Flag=NS(SNIFF=1, RECV_ONLY=2), Layer=NS(FLOW=2))}
        with patch.dict(sys.modules, modules), patch.object(engine, "_prepare_stable_windivert_files"), \
             patch("limiter_engine.threading.Thread") as thread:
            thread.return_value.is_alive.return_value = False
            self.assertFalse(engine.start())
            self.assertIn("offline", engine.last_error)
            ui = NS(engine=engine, store=ConfigStore(self.path))
            self.assertEqual(gui.AppNetLimiterGUI._compute_engine_state(ui)[0], "driver_error")
            self.assertTrue(engine.start())
            self.assertFalse(engine.last_error)
            self.assertEqual(thread.call_count, 4)
            engine.stop()
            self.assertFalse(engine._threads)
            self.assertTrue(engine.start())
            self.assertEqual(thread.call_count, 8)
            engine.stop()

    def test_supervisor_reopens_after_error(self):
        engine = NetworkLimiterEngine()
        engine._running = True
        driver = Mock()
        driver.WinDivert.return_value.open.side_effect = [OSError("busy"), None]
        flags = NS(DEFAULT=0, SNIFF=1, RECV_ONLY=2)
        modules = {"pydivert": driver, "pydivert.consts": NS(Flag=flags, Layer=NS(NETWORK=0), Param=Mock())}
        errors = []

        def finish(_):
            engine._running = False

        engine._run_sniff_recv_loop = finish
        with patch.dict(sys.modules, modules), patch("limiter_engine.threading.Thread"), \
             patch("limiter_engine.time.sleep", side_effect=lambda _: errors.append(engine.last_error)):
            engine._network_supervisor_loop()
        self.assertIn("busy", errors[0])
        self.assertFalse(engine.last_error)
        self.assertEqual(driver.WinDivert.call_count, 2)

        self.assertEqual(driver.WinDivert.call_args.kwargs["priority"], -100)
        self.assertEqual(driver.WinDivert.call_args.kwargs["flags"], 3)

    def test_mode_convergence(self):
        engine = NetworkLimiterEngine()
        engine._running = True
        engine.mapper.resolve_pid = lambda pid: ("x.exe", "")
        engine.sync_rules([AppRule("x", "X", block_all=True)], True)
        calls = []
        first, second = Mock(), Mock()
        driver = Mock()
        driver.WinDivert.side_effect = [first, second]
        driver.WinDivert.check_filter.return_value = (True, 0, "")
        flags = NS(DEFAULT=0, SNIFF=1, RECV_ONLY=2)
        modules = {"pydivert": driver, "pydivert.consts": NS(Flag=flags, Layer=NS(NETWORK=0), Param=Mock())}
        waiting = threading.Event()
        wake = threading.Event()
        driver.windivert_dll.WinDivertShutdown.side_effect = lambda h, how: wake.set() if how == 1 else None

        def receive(w):
            if w is first:
                with engine._pacer._cond:
                    engine._pacer._heap.append((1e15, 1, "pkt", "x.exe", 1, False))
                    engine._pacer._next_time["x.exe", False] = 123
                engine.mapper.register_flow_event(6, 81, 10)
                if wake.wait(3):
                    calls.append("shutdown")
            else:
                engine._running = False

        first.send.side_effect = lambda *a, **kw: calls.append("send")
        first.close.side_effect = lambda: calls.append("close")
        second.open.side_effect = lambda: calls.append(engine._pacer._next_time.get(("x.exe", False)))
        engine._run_shaping_recv_loop = receive
        original = engine._desired_filter

        def desired():
            result = original()
            waiting.set()
            return result

        engine._desired_filter = desired
        with patch.dict(sys.modules, modules):
            worker = threading.Thread(target=engine._shaping_supervisor_loop, daemon=True)
            worker.start()
            self.assertTrue(waiting.wait(2))
            driver.WinDivert.assert_not_called()
            engine.mapper.register_flow_event(6, 80, 10)
            worker.join(5)
            self.assertFalse(worker.is_alive())
        self.assertEqual(calls, ["shutdown", "send", "close", 123])
        self.assertEqual(driver.WinDivert.call_count, 2)
        self.assertEqual(driver.WinDivert.call_args.kwargs["priority"], 0)
        self.assertIn("81", driver.WinDivert.call_args.args[0])

    def test_duplicate_and_cancelled_uac(self):
        ui = Mock()
        calls = []
        def run(**kwargs):
            self.assertEqual(kwargs["wake_event_handle"], 22)
            def loop():
                kwargs["on_request_elevate"]()
                calls.append(release.call_count)
            ui.mainloop.side_effect = loop
            return ui

        with patch.dict(sys.modules, gui=NS(AppNetLimiterGUI=run)), patch.object(sys, "argv", ["app"]), \
             patch.object(main, "acquire_single_instance_mutex", side_effect=[("ALREADY_RUNNING", None), (11, 22)]), \
             patch.object(main, "release_handles") as release, patch.object(main, "set_taskbar_app_id"), \
             patch.object(main, "write_launcher_metadata") as write, patch.object(main, "register_deskband") as reg, \
             patch.object(main, "is_deskband_registered", return_value=False), patch.object(main, "clear_telemetry"), \
             patch.object(main, "is_user_admin", return_value=False), patch.object(main, "NetworkLimiterEngine"), \
             patch.object(main, "ConfigStore", return_value=ConfigStore(self.path)), patch.object(main, "atexit"), \
             patch.object(main, "request_uac_elevation", return_value=False) as uac:
            main.main()
            write.assert_not_called()
            reg.assert_not_called()
            uac.assert_not_called()
            main.main()
            self.assertEqual(uac.call_count, 2)
            self.assertEqual(calls, [0])
            ui.quit_application.assert_not_called()
            release.assert_called_once_with(11, 22)
