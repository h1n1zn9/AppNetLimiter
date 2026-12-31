"""Offline boundaries for issues 10 through 16."""
import ctypes
import importlib.util
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch

from config_store import AppRule, ConfigStore
import deskband_manager as desk
import sys
import limiter_engine as engine
import main
from process_scanner import PortProcessMapper

with patch.dict(sys.modules, customtkinter=NS(CTk=object, CTkToplevel=object), pystray=Mock()):
    import gui

ROOT = Path(__file__).resolve().parents[1]


class IssueTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=ROOT / "tests")
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)

    def test_same_length_corruption_and_failed_copy(self):
        src, dst = self.folder / "src", self.folder / "dst"
        src.write_bytes(b"good")
        dst.write_bytes(b"evil")
        with patch.object(engine, "_protect"), patch.object(engine, "_set_staged_owner"):
            engine.install_verified(src, dst)
            self.assertEqual(dst.read_bytes(), b"good")
            dst.write_bytes(b"evil")
            with patch.object(engine.shutil, "copyfile", side_effect=PermissionError), self.assertRaises(OSError):
                engine.install_verified(src, dst)
            with patch.object(engine.shutil, "copyfile"), self.assertRaises(PermissionError):
                engine.install_verified(src, dst)

    def test_acl_failure_and_reparse(self):
        with patch.object(engine.os, "lstat", return_value=NS(st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)):
            with self.assertRaises(PermissionError):
                engine._check_path("junction", True)
        with (patch.object(engine, "shell32") as shell, patch.object(engine, "kernel32") as kernel,
              patch.object(engine, "descriptor") as descriptor, patch.object(engine, "_check_path"),
              patch.object(engine, "_protect"), patch.object(engine.subprocess, "run") as run):
            descriptor.return_value.__enter__.return_value = None
            shell.SHGetFolderPathW.return_value = 0
            kernel.GetSystemDirectoryW.return_value = 10
            run.return_value.returncode = 1
            with self.assertRaises(PermissionError):
                engine.protected_directory("ProgramData", "Driver")
            self.assertIn("*S-1-5-32-545:(OI)(CI)RX", run.call_args.args[0])
            self.assertEqual(run.call_args.kwargs["creationflags"], subprocess.CREATE_NO_WINDOW)

    def test_machine_deployment_and_fallback(self):
        with (patch.object(desk, "get_shared_ipc_dir", return_value=str(self.folder)),
              patch.object(desk, "is_user_admin", return_value=True),
              patch.object(desk, "protected_directory", return_value="machine") as folder,
              patch.object(desk, "install_verified"), patch.object(desk, "write_launcher_metadata"),
              patch.object(desk, "_write_deskband_keys") as write,
              patch.object(desk, "flush_explorer_deskband_cache")):
            self.assertTrue(desk.register_deskband()[0])
            folder.assert_called_once_with("ProgramFiles", "DeskBand")
            user, machine = write.call_args_list
            self.assertEqual(user.args[:2], (desk.winreg.HKEY_CURRENT_USER, desk.get_deployed_deskband_dll()))
            self.assertEqual(machine.args[:2], (desk.winreg.HKEY_LOCAL_MACHINE, r"machine\AppNetLimiterDeskBand.dll"))
            write.reset_mock()
            folder.side_effect = PermissionError
            self.assertTrue(desk.register_deskband()[0])
            write.assert_called_once_with(*user.args)

    def test_machine_rejects_user_codebase(self):
        with (patch.object(desk, "winreg") as registry,
              patch.dict(os.environ, ProgramFiles=r"C:\Programs", LOCALAPPDATA=r"C:\Local")):
            registry.QueryValueEx.return_value = ("file:///C:/Local/AppNetLimiter/DeskBand/AppNetLimiterDeskBand.dll", 1)
            self.assertTrue(desk.is_deskband_registered())
            self.assertFalse(desk.is_deskband_registered(require_machine=True))
            self.assertTrue(desk.machine_registration_needs_upgrade())

    def test_metadata_skips_batch(self):
        with (patch.object(desk, "get_shared_ipc_dir", return_value=str(self.folder)),
              patch.object(desk, "__file__", str(self.folder / "module.py"))):
            (self.folder / "啟動網路限速器.bat").touch()
            desk.write_launcher_metadata()
            meta = self.folder / "launcher_path.txt"
            self.assertFalse(meta.exists())
            exe = self.folder / "AppNetLimiter.exe"
            exe.touch()
            desk.write_launcher_metadata()
            self.assertEqual(meta.read_text(encoding="utf8"), str(exe))

    def test_multiple_flows_survive_ttl(self):
        for ports in [(0, 0), (80, 443)]:
            mapper = PortProcessMapper()
            mapper.resolve_pid = lambda pid: ("a", "")
            with patch("process_scanner.time.monotonic", return_value=0) as clock:
                for port in ports:
                    mapper.register_flow_event(6, 12, 7, remote_port=port)
                mapper.register_flow_event(6, 12, 7, True, remote_port=ports[0])
                clock.return_value = 60
                with patch("process_scanner.psutil.net_connections", return_value=[]):
                    mapper.refresh_from_system()
                self.assertEqual(mapper.lookup(6, 12)[0], "a")
                mapper.register_flow_event(6, 12, 7, True, remote_port=ports[1])
                self.assertEqual(mapper.lookup(6, 12)[0], "")

    def test_dual_stack_and_idle_ttl(self):
        for ip in ("::", "", "::ffff:127.0.0.1", "::1"):
            mapper = PortProcessMapper()
            mapper.resolve_pid = lambda pid: ("a", "")
            conn = NS(pid=1, family=socket.AF_INET6, type=socket.SOCK_STREAM, laddr=NS(ip=ip, port=12))
            with (patch("process_scanner.psutil.net_connections", return_value=[conn]),
                  patch("process_scanner.time.monotonic", return_value=0) as clock):
                mapper.refresh_from_system()
                clock.return_value = 30
                mapper.refresh_from_system()
                expected = "" if ip == "::1" else "a"
                self.assertEqual(mapper.lookup(6, 12)[0], expected)
                mapper._port_map.pop((socket.AF_INET, 6, 12), None)
                self.assertEqual(mapper.lookup(6, 12)[0], expected)
                clock.return_value = 51
                self.assertEqual(mapper.lookup(6, 12)[0], "")

    def test_rule_rollback(self):
        store = ConfigStore(self.folder / "cfg.json")
        old = store.upsert_rule(AppRule("old", "Old"))
        with patch.object(store, "save", side_effect=OSError):
            for action in (lambda: store.upsert_rule(AppRule("new", "New"), old.app_key),
                           lambda: store.remove_rule("old"), lambda: store.set_rule_enabled("old", False)):
                with self.assertRaises(OSError):
                    action()
                self.assertEqual(store.list_rules(), [old])

    def test_overlay_initialization_does_not_save(self):
        ui = Mock(_overlay=None)
        with patch.object(gui, "MiniOverlayWindow"):
            gui.AppNetLimiterGUI._set_overlay_visible(ui, True, persist=False)
        ui._save_config_safe.assert_not_called()
        ui.store.save.assert_not_called()

    def test_editor_kept_open_on_failure(self):
        dialog = Mock(_existing=None, _selected_exe_path="")
        dialog.master.store.get_rule.return_value = None
        dialog._parse_rate.return_value = 1
        dialog.app_entry.get.return_value = "example.exe"
        dialog.path_var.get.return_value = False
        dialog._on_save.side_effect = OSError("locked")
        with patch.object(gui.messagebox, "showerror") as error:
            gui.RuleEditorDialog._submit(dialog)
            error.assert_called_once()
            dialog.destroy.assert_not_called()

    def test_global_disable_without_write(self):
        ui = Mock()
        ui.global_switch_var.get.return_value = False
        ui.store.save.side_effect = OSError("locked")
        ui._save_config_safe = lambda label: gui.AppNetLimiterGUI._save_config_safe(ui, label)
        with patch.object(gui.messagebox, "showerror") as error:
            gui.AppNetLimiterGUI._on_toggle_global(ui)
            self.assertFalse(ui.store.settings.global_enabled)
            ui._sync_engine_rules.assert_called_once()
            self.assertIn("locked", error.call_args.args[1])

    def test_denied_wakes_unless_handoff(self):
        with (patch.object(main, "kernel32") as kernel, patch.object(main, "descriptor") as descriptor,
              patch.object(ctypes, "get_last_error", return_value=5)):
            descriptor.return_value.__enter__.return_value = None
            kernel.CreateMutexW.return_value = None
            kernel.OpenEventW.return_value = 2**40
            self.assertEqual(main.acquire_single_instance_mutex()[0], "ALREADY_RUNNING")
            main.acquire_single_instance_mutex(signal_wake=False)
            kernel.OpenEventW.assert_called_once_with(2, False, main.WAKE_EVENT_NAME)
            kernel.SetEvent.assert_called_once_with(2**40)
            kernel.CloseHandle.assert_called_once_with(2**40)

    def test_session_and_elevation(self):
        own, other = [Mock(pid=i, info={"name": "explorer.exe"}) for i in (1, 2)]
        with (patch.object(desk, "_session_id", side_effect=lambda pid: 2 if pid == 2 else 1),
              patch.object(desk.psutil, "process_iter", return_value=[own, other]),
              patch.object(desk.time, "sleep"), patch.object(desk, "is_user_admin", return_value=True),
              patch.object(desk.subprocess, "Popen") as launch):
            self.assertFalse(desk.restart_explorer_shell())
            own.kill.assert_called_once()
            other.kill.assert_not_called()
            launch.assert_not_called()

    def test_unregister_residual(self):
        with (patch.object(desk, "_delete_reg_tree"), patch.object(desk, "flush_explorer_deskband_cache"),
              patch.object(desk, "is_deskband_registered", return_value=True)):
            ok, msg = desk.unregister_deskband()
            self.assertFalse(ok)
            self.assertIn("HKLM", msg)

    def test_close_during_reload(self):
        ui = Mock(_quitting=False, _reloading_tray=False, _tray_icon=None)
        with patch.object(gui.threading, "Thread") as thread, patch.object(gui, "restart_explorer_shell") as restart:
            gui.AppNetLimiterGUI._reload_explorer_and_tray(ui)
            gui.AppNetLimiterGUI._on_window_close_button(ui)
            ui.quit_application.assert_not_called()
            restart.assert_not_called()
            thread.call_args.kwargs["target"]()
            restart.assert_called_once()

    def test_compiled_layout_and_launcher(self):
        for name in ("AppNetLimiter.exe", "other.exe", "AppNetLimiter.cmd"):
            (self.folder / name).touch()
        script = """
        $ErrorActionPreference = 'Stop'
        $type = [Reflection.Assembly]::LoadFile($env:TEST_DLL).GetType('AppNetLimiterDeskBand.TaskbarSpeedControl', $true)
        $flags = [Reflection.BindingFlags]'NonPublic,Static'
        $width = $type.GetMethod('TargetWidth', $flags)
        if ($width.Invoke($null, @(998,0,0,1000,900)) -ne 898) {throw 'shrink'}
        if ($width.Invoke($null, @(898,998,0,1000,[int]::MaxValue)) -ne 998) {throw 'restore'}
        if ($width.Invoke($null, @(898,0,0,1000,[int]::MaxValue)) -ne 898) {throw 'unowned'}
        foreach ($scale in 1.25,1.5,2.0) {
            if ($type.GetMethod('Pixels',$flags).Invoke($null,@(136,[single]$scale)) -ne 136*$scale) {throw 'dpi'}
        }
        $band = $type.Assembly.GetType('AppNetLimiterDeskBand.DeskBand')
        $il = $band.GetMethod('GetBandInfo').GetMethodBody().GetILAsByteArray()
        $token = [BitConverter]::GetBytes($type.GetMethod('Pixels',$flags).MetadataToken)
        if ([regex]::Matches([BitConverter]::ToString($il), [BitConverter]::ToString($token)).Count -lt 4) {throw 'actual dpi'}
        $valid = $type.GetMethod('ValidLauncher',$flags)
        foreach ($file in 'AppNetLimiter.exe','other.exe','AppNetLimiter.cmd') {
            if ($valid.Invoke($null,@([string](Join-Path $env:TEST_DIR $file))) -ne ($file -eq 'AppNetLimiter.exe')) {throw $file}
        }
        """
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], check=True,
                       env=dict(os.environ, TEST_DLL=str(ROOT / "deskband/AppNetLimiterDeskBand.dll"),
                                TEST_DIR=str(self.folder)))

    def test_stale_user_server_allows_machine(self):
        with (patch.object(desk, "winreg") as reg,
              patch.dict(os.environ, ProgramFiles="C:/Programs", LOCALAPPDATA="C:/Local")):
            user, machine = [(f"file:///C:/{base}/AppNetLimiter/DeskBand/AppNetLimiterDeskBand.dll", 1)
                             for base in ("Local", "Programs")]
            reg.QueryValueEx.side_effect = [user, ("stale", 1), machine, machine]
            self.assertTrue(desk.is_deskband_registered())

    def test_filter_precision_and_overflow(self):
        rule = AppRule("a", "A", ul_limit_kbps=1)
        ports = {(2, 6, n): (8, "a", "", 0) for n in [10, 11, 12, 14, 15]}
        ports[2, 17, 53] = (9, "b", "", 0)
        rules = {"a": rule}
        build = engine.build_shaping_filter
        self.assertIsNone(build(rules, {}))
        self.assertEqual(build(rules, ports, lambda _: True),
                         "!loopback and outbound and ((tcp.SrcPort >= 10 and tcp.SrcPort <= 12)"
                         " or tcp.SrcPort == 14 or tcp.SrcPort == 15)")
        rules["b"] = AppRule("b", "B", dl_limit_kbps=5)
        self.assertEqual(build(rules, ports, lambda x: "tcp." not in x),
                         "!loopback and (outbound and (tcp) or inbound and (udp.DstPort == 53))")
        self.assertIn("tcp.SrcPort", build(rules, ports, lambda x: "udp." not in x))
        rule.block_all = rules["b"].block_all = True
        self.assertEqual(build(rules, ports, lambda x: "." not in x),
                         "!loopback and (outbound and (tcp or udp) or inbound and (tcp or udp))")
        rule.enabled = rules["b"].enabled = False
        self.assertIsNone(build(rules, ports))

    def test_target_notifications_and_duplicate_endpoint(self):
        e = engine.NetworkLimiterEngine()
        e.sync_rules([AppRule("a", "A", ul_limit_kbps=1)], True)
        e._schedule_reload = Mock()
        m = e.mapper
        m.resolve_pid = Mock(side_effect=[("b.exe", ""), ("a.exe", ""), ("", "")])
        m.register_flow_event(6, 10, 10)
        m.register_flow_event(6, 10, 10, True)
        e._schedule_reload.assert_not_called()
        for _ in range(2):
            m.register_flow_event(17, 11, 11, remote_port=53)
        m.register_flow_event(17, 11, 11, True, remote_port=53)
        self.assertEqual(m.lookup(17, 11)[0], "a.exe")
        self.assertEqual(m.resolve_pid.call_count, 2)
        e._schedule_reload.assert_called_once_with(0.04)
        m.register_flow_event(17, 11, 11, True, remote_port=53)
        e._schedule_reload.assert_called_with(1.75)
        m.register_flow_event(17, 11, 12)
        self.assertFalse(m._flows)

    def test_zero_remote_and_flow_failure(self):
        e = engine.NetworkLimiterEngine()
        e._driver_active = e._running = True
        w = e._flow_divert = Mock(is_open=True)
        flow = NS(RemoteAddr=(ctypes.c_uint32 * 4)(), LocalPort=123, ProcessId=9, Protocol=17)
        w.recv.side_effect = [NS(event=1, wd_addr=NS(u=NS(Flow=flow))), *[OSError("offline")] * 3]
        e.mapper.register_flow_event = Mock()
        with patch.dict(sys.modules, pydivert=Mock()):
            e._flow_listener_loop()
        self.assertEqual(e.mapper.register_flow_event.call_args.kwargs["remote_addr"], "")
        self.assertFalse(e.driver_active)
        self.assertIsNone(e._flow_divert)
        self.assertIn("offline", e.last_error)
        w.close.assert_called_once()

    def test_sniff_fallback(self):
        e = engine.NetworkLimiterEngine()
        e._active_net_divert = Mock(is_open=True)
        for active in (True, False):
            e._sniff_active = active
            e._inject_and_record(None, "x", 10, False)
        self.assertEqual(e.stats.get_snapshot()[2]["x"].total_ul_bytes, 10)

    @unittest.skipUnless(importlib.util.find_spec("pydivert"), "pydivert 未安裝")
    def test_native_filter_compiler_without_driver(self):
        rules = {"a": AppRule("a", "A", ul_limit_kbps=1)}
        ports = {(2, 6, n): (8, "a", "", 0) for n in range(1, 1001, 2)}
        build = engine.build_shaping_filter
        self.assertEqual(build(rules, ports), "!loopback and outbound and (tcp)")
        ports[2, 17, 53] = (8, "a", "", 0)
        self.assertEqual(build(rules, ports), "!loopback and outbound and (tcp or udp.SrcPort == 53)")
        ports.update({(2, 17, n): (8, "a", "", 0) for n in range(1, 1001, 2)})
        self.assertEqual(build(rules, ports), "!loopback and outbound and (tcp or udp)")

    def test_scan_notifies_only_on_identity_change(self):
        e = engine.NetworkLimiterEngine()
        e.sync_rules([AppRule("a", "A", block_all=True)], True)
        e._schedule_reload = Mock()
        m = e.mapper
        m.resolve_pid = lambda pid: ("a.exe" if pid == 20 else "other.exe", "")
        conn = NS(pid=20, family=socket.AF_INET, type=socket.SOCK_STREAM, laddr=NS(port=123))
        with patch("process_scanner.psutil.net_connections", return_value=[conn]):
            m.refresh_from_system()
            m.refresh_from_system()
            e._schedule_reload.assert_called_once_with(0)
            conn.pid = 30
            m.refresh_from_system()
            e._schedule_reload.assert_called_with(1.75)
            self.assertIsNone(e._desired_filter())
