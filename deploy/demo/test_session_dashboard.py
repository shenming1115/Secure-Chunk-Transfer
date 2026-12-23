"""Session dashboard integration policy tests; all process and network calls are mocked."""
import argparse
import base64
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

import demo

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("session_dashboard_remote", HERE / "remote_linux.py")
remote = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(remote)
RUN_A = "20261019T100000Z-1234abcd"
RUN_B = "20261019T110000Z-1234abcd"


class DashboardArgumentsTests(unittest.TestCase):
    def test_live_argv_uses_only_fixed_loopback_and_file_arguments(self):
        args = demo.dashboard_argv("/home/demo/session/transferctl", "/home/demo/session", "/home/demo/session")
        self.assertEqual(args[:6], ["/home/demo/session/transferctl", "session", "-listen", "127.0.0.1:8788",
                                   "-control-token-file", "/home/demo/session/session-control-token.txt"])
        self.assertEqual(args[6:], ["-events", "/home/demo/session/events.jsonl", "-checkpoint-dir", "/home/demo/session"])
        self.assertNotIn("-secret-file", args)
        self.assertNotIn("dev-secret", args)
        self.assertFalse(any("?" in value for value in args))

    def test_replay_and_mac_are_explicit_file_paths(self):
        target = "/home/demo/session/scenario-runs/" + RUN_A
        receipt = "/home/demo/session/scenario-records/" + RUN_A + ".receipt.json"
        args = demo.dashboard_argv("/home/demo/session/transferctl", "/home/demo/session", target,
                                   replay=True, receipt=receipt, verify_mac=True)
        self.assertIn("-replay", args)
        self.assertNotIn("-events", args)
        self.assertNotIn("-checkpoint-dir", args)
        self.assertEqual(args[args.index("-receipt-file") + 1], receipt)
        self.assertEqual(args[args.index("-secret-file") + 1], target + "/transfer-secret.txt")

    def test_parser_dashboard_accepts_only_scenario_id_and_mac_opt_in(self):
        common = ["--hosts", "hosts.json", "--known-hosts", "known_hosts.demo", "--identity-public", "demo.pub", "--dist", "dist"]
        args = demo.parser().parse_args(common + ["dashboard"])
        self.assertIsNone(args.replay)
        self.assertFalse(args.verify_mac)
        args = demo.parser().parse_args(common + ["dashboard", "--replay", RUN_A, "--verify-mac"])
        self.assertEqual(args.replay, RUN_A)
        self.assertTrue(args.verify_mac)

    def test_build_includes_transferctl_for_both_existing_targets(self):
        source = (HERE / "build.sh").read_text(encoding="utf-8")
        self.assertIn("COMMANDS=(sender receiver agent coordinator receiver-keygen agent-keygen transferctl)", source)
        self.assertIn("for target_os in linux windows", source)
        self.assertIn("if len(files) != 15:", source)
        self.assertEqual(len(demo.APPS), 7)

    def test_build_guards_untracked_go_and_embedded_assets_before_and_after_build(self):
        source = (HERE / "build.sh").read_text(encoding="utf-8")
        guard = "status --porcelain --untracked-files=normal -- '*.go' go.mod go.sum internal/transferctl/consoleui/assets"
        self.assertEqual(source.count(guard), 2)
        self.assertNotRegex(source, r"--untracked-files=no(?:\s|$)")
        self.assertIn("embedded_console_assets_clean=true", source)
        self.assertIn("untracked_go_sources_absent=true", source)
        # The narrow source guard intentionally omits the untracked demo files.
        self.assertNotIn("deploy/demo", guard)

    def test_demo_explicitly_records_exact_trust_snapshots_without_changing_go_default(self):
        hosts = [demo.Host("r1", "linux", "192.0.2.10", 53808, "capdemo", "127.0.0.1:9101", "http://127.0.0.1:9101", "/home/demo/session")]
        args = demo.coordinator_argv("/home/demo/session/coordinator", "/home/demo/session", hosts, "nats://127.0.0.1:24222")
        self.assertEqual(args[args.index("-trust-snapshot-interval") + 1], "2s")
        self.assertEqual(args[args.index("-max-in-flight-per-lane") + 1], "3")
        self.assertNotIn("-lease-timeout", args)
        self.assertNotIn("-max-attempts", args)


class DashboardTargetTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="session-dashboard-paths-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.addCleanup(mock.patch.stopall)
        # Directory permissions are checked by existing private_dir tests. Here the
        # exact selection and traversal rules are tested on both Windows and Linux.
        def private(path):
            path = Path(path)
            if path.is_symlink() or not path.is_dir() or any(p.is_symlink() for p in path.parents):
                raise demo.DemoError("not a private real directory")
            return path
        mock.patch.object(demo, "private_dir", side_effect=private).start()

    def make_scenario(self, name):
        path = self.base / "scenario-runs" / name
        path.mkdir(parents=True)
        (path / "events.jsonl").write_text("{}\n", encoding="utf-8")
        return path

    def test_current_workdir_precedes_latest_scenario(self):
        self.make_scenario(RUN_A)
        (self.base / "events.jsonl").write_text("{}\n", encoding="utf-8")
        self.assertEqual(demo.dashboard_target(self.base), (self.base, None))

    def test_latest_scenario_and_optional_public_receipt(self):
        self.make_scenario(RUN_A)
        target = self.make_scenario(RUN_B)
        records = self.base / "scenario-records"
        records.mkdir()
        receipt = records / (RUN_B + ".receipt.json")
        receipt.write_text("{}", encoding="utf-8")
        self.assertEqual(demo.dashboard_target(self.base), (target, receipt))

    def test_replay_chooses_exact_id_instead_of_latest(self):
        expected = self.make_scenario(RUN_A)
        self.make_scenario(RUN_B)
        self.assertEqual(demo.dashboard_target(self.base, RUN_A), (expected, None))

    def test_replay_rejects_paths_and_bad_ids(self):
        for bad in ("../" + RUN_A, "/tmp/session", "latest", RUN_A + "/child", "", RUN_A + "\n"):
            with self.subTest(value=bad), self.assertRaises(demo.DemoError):
                demo.dashboard_target(self.base, bad)

    def test_corrupt_latest_is_reported_without_falling_back(self):
        self.make_scenario(RUN_A)
        (self.base / "scenario-runs" / RUN_B).mkdir()
        with self.assertRaises(demo.DemoError):
            demo.dashboard_target(self.base)

    def test_no_session_does_not_generate_events_or_receipts(self):
        (self.base / "scenario-runs").mkdir()
        with self.assertRaises(demo.DemoError):
            demo.dashboard_target(self.base)
        self.assertEqual(list((self.base / "scenario-runs").iterdir()), [])


class DashboardTokenTests(unittest.TestCase):
    def test_new_token_uses_system_entropy_and_private_exclusive_writer(self):
        with tempfile.TemporaryDirectory(prefix="session-dashboard-token-") as folder:
            path = Path(folder) / "session-control-token.txt"
            with mock.patch.object(demo.os, "urandom", return_value=b"\x99" * 32) as entropy, \
                    mock.patch.object(demo, "write_file") as writer:
                demo.dashboard_token(path)
            entropy.assert_called_once_with(32)
            encoded = base64.urlsafe_b64encode(b"\x99" * 32).rstrip(b"=")
            writer.assert_called_once_with(path, encoded + b"\n")
            # Existing batch.LoadControlToken uses RawURLEncoding and requires
            # exactly 32 decoded bytes, so hex64 would be rejected by Go.
            self.assertEqual(len(encoded), 43)
            self.assertEqual(base64.urlsafe_b64decode(encoded + b"="), b"\x99" * 32)
            self.assertNotIn(b"=", encoded)

    def test_existing_token_is_validated_without_reading_its_value(self):
        path = mock.Mock(spec=Path)
        path.exists.return_value = True
        path.stat.return_value = mock.Mock(st_uid=73, st_mode=stat.S_IFREG | 0o600, st_size=65)
        with mock.patch.object(demo, "Path", return_value=path), \
                mock.patch.object(demo, "regular", return_value=path), \
                mock.patch.object(demo.os, "getuid", return_value=73, create=True), \
                mock.patch.object(demo, "write_file") as writer:
            demo.dashboard_token("not-opened")
        path.read_bytes.assert_not_called()
        path.read_text.assert_not_called()
        writer.assert_not_called()

    def test_existing_token_with_public_mode_or_wrong_owner_is_rejected(self):
        for owner, mode, size in ((74, 0o600, 65), (73, 0o644, 65), (73, 0o600, 0), (73, 0o600, 257)):
            with self.subTest(owner=owner, mode=mode, size=size):
                path = mock.Mock(spec=Path)
                path.exists.return_value = True
                path.stat.return_value = mock.Mock(st_uid=owner, st_mode=stat.S_IFREG | mode, st_size=size)
                with mock.patch.object(demo, "Path", return_value=path), \
                        mock.patch.object(demo, "regular", return_value=path), \
                        mock.patch.object(demo.os, "getuid", return_value=73, create=True), \
                        self.assertRaises(demo.DemoError):
                    demo.dashboard_token("not-opened")


class DashboardReadinessTests(unittest.TestCase):
    def setUp(self):
        self.tool = mock.Mock()
        self.tool.remote.return_value = {"alive": True}

    def test_listener_preflight_only_binds_loopback(self):
        sock = mock.MagicMock()
        sock.__enter__.return_value = sock
        with mock.patch.object(demo.socket, "socket", return_value=sock):
            demo.dashboard_port_available()
        sock.bind.assert_called_once_with(("127.0.0.1", 8788))

    def test_used_listener_is_rejected(self):
        sock = mock.MagicMock()
        sock.__enter__.return_value = sock
        sock.bind.side_effect = OSError("public-offline-occupied-marker")
        with mock.patch.object(demo.socket, "socket", return_value=sock), self.assertRaises(demo.DemoError):
            demo.dashboard_port_available()

    def test_owned_live_process_and_unauthenticated401_are_required(self):
        error = demo.urllib.error.HTTPError("http://127.0.0.1:8788/api/status", 401, "marker", {}, None)
        with mock.patch.object(demo.time, "monotonic", side_effect=[0, 0]), \
                mock.patch.object(demo.urllib.request, "urlopen", side_effect=error) as request:
            demo.dashboard_ready(self.tool)
        request.assert_called_once_with("http://127.0.0.1:8788/api/status", timeout=1)
        self.tool.remote.assert_called_once_with(self.tool.dc, {"op": "status", "role": "dashboard"})

    def test_dead_owned_process_never_causes_a_request_to_other_listener(self):
        self.tool.remote.return_value = {"alive": False}
        with mock.patch.object(demo.time, "monotonic", side_effect=[0, 0]), \
                mock.patch.object(demo.urllib.request, "urlopen") as request, self.assertRaises(demo.DemoError):
            demo.dashboard_ready(self.tool)
        request.assert_not_called()

    def test_api_without_authentication_is_refused_as_unsafe(self):
        response = mock.MagicMock()
        with mock.patch.object(demo.time, "monotonic", side_effect=[0, 0]), \
                mock.patch.object(demo.urllib.request, "urlopen", return_value=response), self.assertRaises(demo.DemoError):
            demo.dashboard_ready(self.tool)

    def test_connection_delay_is_bounded_and_does_not_send_token(self):
        error = demo.urllib.error.URLError("public-offline-starting-marker")
        with mock.patch.object(demo.time, "monotonic", side_effect=[0, 0, 11]), \
                mock.patch.object(demo.time, "sleep") as pause, \
                mock.patch.object(demo.urllib.request, "urlopen", side_effect=error) as request, \
                self.assertRaises(demo.DemoError):
            demo.dashboard_ready(self.tool, timeout=10)
        pause.assert_called_once_with(0.1)
        self.assertEqual(request.call_count, 1)


class DashboardLaunchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="session-dashboard-launch-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        (self.work / "transferctl").write_bytes(b"public-offline-binary-marker")
        (self.work / "remote_linux.py").write_bytes(b"public-offline-helper-marker")
        self.tool = demo.Demo.__new__(demo.Demo)
        self.tool.work = self.work
        self.tool.dc = demo.Host("r1", "linux", "192.0.2.10", 53808, "capdemo", "127.0.0.1:9101", "http://127.0.0.1:9101", str(self.work))
        self.tool.args = argparse.Namespace(replay=None, verify_mac=False)
        self.tool.dist, self.tool.transport = self.work / "dist", mock.Mock()
        self.tool.remote = mock.Mock(side_effect=lambda host, request:
                                     {"ok": True, "alive": False, "recorded": False} if request["op"] == "status"
                                     else {"ok": True, "pid": 731})
        self.push = {"verified": True, "hosts": {"r1": {name: demo.sha256(self.work / name)
                     for name in ("transferctl", "remote_linux.py")}}}

    def launch(self, terminal=False):
        output = io.StringIO()
        if terminal:
            output.isatty = lambda: True
        with mock.patch.object(demo, "read_json", return_value=self.push), \
                mock.patch.object(demo, "private_dir", side_effect=Path), \
                mock.patch.object(demo.LocalDashboard, "remote", autospec=True,
                                  side_effect=lambda runtime, host, request: self.tool.remote(host, request)), \
                mock.patch.object(demo, "dashboard_target", return_value=(self.work, None)), \
                mock.patch.object(demo, "dashboard_token") as token, \
                mock.patch.object(demo, "dashboard_port_available"), \
                mock.patch.object(demo, "dashboard_ready"), \
                mock.patch.object(demo, "write_json") as receipt, contextlib.redirect_stdout(output):
            result = self.tool.dashboard()
        return result, token, receipt, output.getvalue()

    def test_launch_is_dc_local_and_uses_owned_dashboard_role(self):
        result, token, receipt, output = self.launch()
        self.assertEqual(result["pid"], 731)
        requests = [call.args for call in self.tool.remote.call_args_list]
        self.assertEqual(len(requests), 2)
        self.assertTrue(all(host.id == "r1" for host, request in requests))
        self.assertEqual(requests[-1][1]["role"], "dashboard")
        self.assertEqual(requests[-1][1]["exe"], "transferctl")
        self.assertEqual(requests[-1][1]["argv"][0], "session")
        token.assert_called_once_with(self.work / "session-control-token.txt")
        self.assertNotIn("-secret-file", requests[-1][1]["argv"])
        self.assertIn("ssh -L 8788:127.0.0.1:8788 -p 53808 root@192.0.2.10", output)
        self.assertIn("http://127.0.0.1:8788/", output)
        self.assertEqual(receipt.call_args.args[1]["read_only"], True)
        self.assertFalse(any("token" in key or "secret" in key for key in receipt.call_args.args[1]))

    def test_old_package_is_rejected_without_any_process_request(self):
        self.push["hosts"]["r1"].clear()
        with self.assertRaises(demo.DemoError):
            self.launch()
        self.tool.remote.assert_not_called()

    def test_binary_hash_mismatch_is_rejected_before_start(self):
        self.push["hosts"]["r1"]["transferctl"] = "0" * 64
        with self.assertRaises(demo.DemoError):
            self.launch()
        self.tool.remote.assert_not_called()

    def test_running_dashboard_is_not_replaced_or_signalled(self):
        self.tool.remote.side_effect = None
        self.tool.remote.return_value = {"ok": True, "alive": True, "recorded": True}
        with self.assertRaises(demo.DemoError):
            self.launch()
        self.assertEqual(self.tool.remote.call_count, 1)
        self.assertEqual(self.tool.remote.call_args.args[1]["op"], "status")

    def test_first_launch_explicit_tty_show_once_is_absent_from_receipt(self):
        value = base64.urlsafe_b64encode(b"P" * 32).rstrip(b"=").decode()
        token = self.work / "session-control-token.txt"
        token.write_text(value + "\n")
        self.tool.args.show_token = True
        with mock.patch.object(demo.os, "getuid", return_value=token.stat().st_uid, create=True), \
                mock.patch.object(demo.stat, "S_IMODE", return_value=0o600):
            result, _, receipts, output = self.launch(terminal=True)
        self.assertEqual(output.count(value), 1)
        self.assertNotIn(value, json.dumps(result))
        self.assertNotIn(value, json.dumps(receipts.call_args.args[1]))


class DashboardHelperPolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="session-dashboard-helper-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        for name in ("session-control-token.txt", "events.jsonl", "transfer-secret.txt"):
            (self.base / name).write_text("public-offline-marker\n", encoding="utf-8")
        # This policy test supplies ownership/mode metadata; actual POSIX behavior
        # is covered by the existing native helper integration suite.
        self.uid = self.base.stat().st_uid
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(remote.os, "geteuid", return_value=self.uid, create=True).start()
        mock.patch.object(remote.stat, "S_IMODE", side_effect=lambda mode: 0o700 if stat.S_ISDIR(mode) else 0o600).start()
        self.argv = ["session", "-listen", "127.0.0.1:8788", "-control-token-file", str(self.base / "session-control-token.txt"),
                     "-events", str(self.base / "events.jsonl"), "-checkpoint-dir", str(self.base)]

    def test_only_dashboard_role_adds_transferctl_and_existing_file_rule_stays_flat(self):
        self.assertEqual(remote.ROLES["dashboard"], "transferctl")
        self.assertTrue(remote.allowed_name("dashboard.pid.json"))
        self.assertTrue(remote.allowed_name("session-control-token.txt"))
        with self.assertRaises(ValueError):
            remote.checked_argv(self.base, ["-manifest", str(self.base / "scenario-runs" / "manifest.json")])

    def test_valid_live_and_mac_options_are_accepted(self):
        self.assertEqual(remote.checked_dashboard_argv(self.base, self.argv), self.argv)
        args = self.argv + ["-secret-file", str(self.base / "transfer-secret.txt")]
        self.assertEqual(remote.checked_dashboard_argv(self.base, args), args)

    def test_public_listener_control_command_and_unknown_flags_are_rejected(self):
        cases = [["console", *self.argv[1:]], ["stop", *self.argv[1:]],
                 [*self.argv, "-secret", "public-offline-marker"], [*self.argv, "-receivers", "r1=http://127.0.0.1:1"]]
        outside = list(self.argv)
        outside[2] = "0.0.0.0:8788"
        cases.append(outside)
        duplicate = self.argv + ["-listen", "127.0.0.1:8788"]
        cases.append(duplicate)
        for args in cases:
            with self.subTest(argv=args), self.assertRaises(ValueError):
                remote.checked_dashboard_argv(self.base, args)

    def test_outside_source_and_wrong_token_are_rejected(self):
        for index, bad in ((4, str(self.base.parent / "token.txt")), (6, str(self.base.parent / "events.jsonl")),
                           (8, str(self.base.parent))):
            args = list(self.argv)
            args[index] = bad
            with self.subTest(index=index), self.assertRaises(ValueError):
                remote.checked_dashboard_argv(self.base, args)

    def test_replay_must_be_exact_scoped_directory(self):
        target = self.base / "scenario-runs" / RUN_A
        target.mkdir(parents=True)
        args = self.argv[:5] + ["-replay", str(target)]
        self.assertEqual(remote.checked_dashboard_argv(self.base, args), args)
        for bad in (self.base.parent, self.base / "scenario-runs", self.base / "scenario-runs" / "latest"):
            with self.subTest(path=bad), self.assertRaises(ValueError):
                remote.checked_dashboard_argv(self.base, self.argv[:5] + ["-replay", str(bad)])

    def test_receipt_path_cannot_select_private_key_or_unrelated_json(self):
        for bad in (self.base / "r1.private.json", self.base / "push-receipt.json", self.base.parent / "receipt.json"):
            with self.subTest(path=bad), self.assertRaises(ValueError):
                remote.checked_dashboard_argv(self.base, self.argv + ["-receipt-file", str(bad)])

    def test_windows_verifier_accepts_binary_without_new_native_api_or_role(self):
        source = (HERE / "remote_windows.ps1").read_text(encoding="utf-8")
        header = source.split("$DemoNativeSource", 1)[0]
        roles = header.split("$DemoRoles = @{", 1)[1].split("}", 1)[0]
        self.assertIn("'transferctl.exe'", header)
        self.assertNotIn("dashboard", roles)


class ScenarioDashboardTests(unittest.TestCase):
    def test_parser_exposes_live_scenario_and_owned_dashboard_stop(self):
        common = ["--hosts", "hosts.json", "--known-hosts", "known_hosts.demo", "--identity-public", "demo.pub", "--dist", "dist"]
        args = demo.parser().parse_args(common + ["scenario", "normal", "--nats-server", "nats-server", "--dashboard"])
        self.assertTrue(args.dashboard)
        args = demo.parser().parse_args(common + ["dashboard", "--stop"])
        self.assertTrue(args.stop)
        self.assertIsNone(args.replay)

    def test_replay_uses_scenario_pins_and_only_local_r1_without_base_push(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            target = base / "scenario-runs" / RUN_A
            target.mkdir(parents=True)
            records = base / "scenario-records"
            records.mkdir()
            for name in ("transferctl", "remote_linux.py", "events.jsonl"):
                (target / name).write_bytes(b"public-offline-" + name.encode())
            (records / (RUN_A + ".hosts.json")).write_text('{"hosts": []}')
            (target / "build-info.txt").write_text("session_metadata_flags=hosts-file,read-only-file\n")
            pins = {name: demo.sha256(target / name) for name in ("transferctl", "remote_linux.py", "build-info.txt")}
            (target / "push-receipt.json").write_text(json.dumps({"verified": True, "hosts": {"r1": pins}}))
            tool = demo.Demo.__new__(demo.Demo)
            tool.work, tool.dist, tool.transport = base, base / "dist", mock.Mock()
            tool.dc = demo.Host("r1", "linux", "192.0.2.10", 53808, "capdemo", "127.0.0.1:9101", "http://127.0.0.1:9101", str(base))
            tool.args = argparse.Namespace(replay=RUN_A, verify_mac=False, stop=False)
            requests = []
            def dispatch(runtime, host, request):
                requests.append((runtime.work, host, request))
                self.assertEqual(host.id, "r1")
                self.assertEqual(Path(host.workdir), target)
                return {"ok": True, "alive": False, "recorded": False, "pid": 891}
            with mock.patch.object(demo, "private_dir", side_effect=Path), \
                    mock.patch.object(demo.LocalDashboard, "remote", autospec=True, side_effect=dispatch), \
                    mock.patch.object(demo, "dashboard_port_available"), mock.patch.object(demo, "dashboard_ready"), \
                    mock.patch.object(demo, "dashboard_token") as token, mock.patch.object(demo, "write_json") as write, \
                    contextlib.redirect_stdout(io.StringIO()):
                result = tool.dashboard()
            self.assertFalse((base / "push-receipt.json").exists())
            self.assertEqual(result["process_directory"], str(target))
            self.assertEqual([request[2]["op"] for request in requests], ["status", "start"])
            argv = requests[-1][2]["argv"]
            self.assertEqual(argv[argv.index("-replay") + 1], str(target))
            self.assertEqual(argv[argv.index("-hosts-file") + 1], str(records / (RUN_A + ".hosts.json")))
            token.assert_called_once_with(base / "session-control-token.txt")
            self.assertEqual(write.call_args.args[0], base / "dashboard-receipt.json")
            tool.transport.assert_not_called()

    def test_old_verified_scene_uses_current_local_helper_without_new_binary_flags(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            target = base / "scenario-runs" / RUN_A
            target.mkdir(parents=True)
            (target / "transferctl").write_bytes(b"public-offline-legacy-binary")
            (target / "events.jsonl").write_bytes(b"public-offline-legacy-events")
            (base / "scenario-records").mkdir()
            (base / "scenario-records" / (RUN_A + ".hosts.json")).write_text('{"hosts": []}')
            (target / "push-receipt.json").write_text(json.dumps({"verified": True, "hosts": {"r1": {
                "transferctl": demo.sha256(target / "transferctl")}}}))
            tool = demo.Demo.__new__(demo.Demo)
            tool.work = base
            tool.dc = demo.Host("r1", "linux", "192.0.2.10", 53808, "capdemo", "127.0.0.1:9101", "http://127.0.0.1:9101", str(base))
            tool.args = argparse.Namespace(replay=RUN_A, verify_mac=False, stop=False)
            helper = mock.Mock()
            helper.execute.side_effect = lambda request, **kwargs: {"ok": True, "alive": False, "recorded": False, "pid": 212}
            output = io.StringIO()
            with mock.patch.object(demo, "private_dir", side_effect=Path), \
                    mock.patch.object(demo, "dashboard_helper", return_value=helper), \
                    mock.patch.object(demo, "dashboard_ready"), mock.patch.object(demo, "dashboard_token"), \
                    mock.patch.object(demo, "dashboard_port_available"), mock.patch.object(demo, "write_json"), \
                    contextlib.redirect_stdout(output):
                tool.dashboard()
            self.assertFalse((base / "push-receipt.json").exists())
            self.assertFalse((target / "remote_linux.py").exists())
            self.assertEqual(helper.execute.call_count, 2)
            request = helper.execute.call_args.args[0]
            self.assertEqual(request["workdir"], str(target))
            self.assertEqual(helper.execute.call_args.kwargs, {"helper_parent": target})
            self.assertNotIn("-hosts-file", request["argv"])
            self.assertIn("Legacy session binary", output.getvalue())

    def test_local_adapter_rejects_receiver_other_roles_and_all_other_operations(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            dc = demo.Host("r1", "linux", "192.0.2.10", 53808, "capdemo", "127.0.0.1:9101", "http://127.0.0.1:9101", str(base))
            helper = mock.Mock()
            with mock.patch.object(demo, "dashboard_helper", return_value=helper):
                runtime = demo.LocalDashboard(dc, base, "0" * 64)
            for request in ({"op": "stop", "role": "receiver"}, {"op": "keygen", "role": "dashboard"},
                            {"op": "collect", "role": "dashboard"}, {"op": "start", "role": "dashboard", "exe": "sender"}):
                with self.subTest(request=request), self.assertRaises(demo.DemoError):
                    runtime.remote(dc, request)
            other = demo.Host(**{**vars(dc), "id": "r2"})
            with self.assertRaises(demo.DemoError):
                runtime.remote(other, {"op": "status", "role": "dashboard"})
            helper.execute.assert_not_called()

    def test_base_stop_needs_no_base_push_and_cannot_contact_receiver_hosts(self):
        with tempfile.TemporaryDirectory() as folder:
            tool = demo.Demo.__new__(demo.Demo)
            tool.work = Path(folder)
            tool.remote = mock.Mock(side_effect=AssertionError("no Receiver or transfer-runtime operation allowed"))
            tool.dashboard_stop = mock.Mock(return_value={"state": "stopped"})
            with contextlib.redirect_stdout(io.StringIO()):
                tool.stop()
            tool.dashboard_stop.assert_called_once_with()
            tool.remote.assert_not_called()

    def test_stop_uses_base_owner_to_resolve_exact_scenario_runtime(self):
        with tempfile.TemporaryDirectory() as folder:
            tool = demo.Demo.__new__(demo.Demo)
            tool.work = Path(folder)
            target = tool.work / "scenario-runs" / RUN_A
            (tool.work / "dashboard-receipt.json").write_text(json.dumps({"process_directory": str(target)}))
            runtime = mock.Mock()
            runtime.remote.return_value = {"state": "stopped"}
            tool.dashboard_runtime = mock.Mock(return_value=runtime)
            self.assertEqual(tool.dashboard_stop(locked=True), {"state": "stopped"})
            tool.dashboard_runtime.assert_called_once_with(target)
            runtime.remote.assert_called_once_with(runtime.dc, {"op": "stop", "role": "dashboard"})

    def test_live_starts_after_push_before_run_and_cleanup_keeps_dashboard(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            (base / "nats-server").write_bytes(b"public-offline-NATS-not-executed")
            child_path = base / "child"
            child_path.mkdir()
            child = mock.Mock()
            child.work, child.hosts = child_path, []
            order = []
            for phase in ("push", "keygen", "prepare", "start_receivers", "run", "verify", "stop", "collect"):
                def action(phase=phase, **kwargs):
                    order.append(phase)
                    if phase == "push":
                        (child_path / "push-receipt.json").write_text("{}")
                    if phase == "verify":
                        (child_path / "demo-report.json").write_text(json.dumps({"run": {"coordinator_returncode": 0, "fault_effective": None},
                            "lanes": {rid: {"status": "PASS"} for rid in demo.IDS}}))
                    return 0
                getattr(child, phase).side_effect = action
            parent = mock.Mock()
            parent.work, parent.hosts = base, []
            parent.args = argparse.Namespace(source=None, nats_server=str(base / "nats-server"), scenario="normal", after_chunks=None, dashboard=True)
            parent.dashboard.side_effect = lambda **kwargs: order.append("dashboard")
            def construct(args):
                child.args = args
                return child
            with mock.patch.object(demo, "Demo", side_effect=construct), \
                    mock.patch.object(demo, "private_dir", side_effect=Path), \
                    mock.patch.object(demo, "dashboard_operation", return_value=contextlib.nullcontext()), \
                    mock.patch.object(demo.os, "O_NOFOLLOW", 0, create=True), \
                    mock.patch.dict(os.environ, {}, clear=True), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(demo.run_scenario(parent), 0)
            self.assertEqual(order, ["push", "dashboard", "keygen", "prepare", "start_receivers", "run", "verify", "stop", "collect"])
            child.stop.assert_called_once_with(keep_dashboard=True)
            child.dashboard.assert_not_called()
            self.assertTrue(parent.dashboard.call_args.kwargs["live"])

    def test_scenario_helper_accepts_base_token_and_future_live_files_only(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            target = base / "scenario-runs" / RUN_A
            target.mkdir(parents=True)
            records = base / "scenario-records"
            records.mkdir()
            (base / "session-control-token.txt").write_text("public-offline-token-marker")
            hosts = records / (RUN_A + ".hosts.json")
            hosts.write_text('{"hosts": []}')
            # The helper policy uses native paths here; POSIX launcher formatting
            # is separately asserted with literal DC paths above.
            argv = ["session", "-listen", "127.0.0.1:8788", "-control-token-file", str(base / "session-control-token.txt"),
                    "-events", str(target / "events.jsonl"), "-checkpoint-dir", str(target),
                    "-receipt-file", str(records / (RUN_A + ".receipt.json")), "-hosts-file", str(hosts)]
            with mock.patch.object(remote.os, "geteuid", return_value=base.stat().st_uid, create=True), \
                    mock.patch.object(remote.stat, "S_IMODE", side_effect=lambda mode: 0o700 if stat.S_ISDIR(mode) else 0o600):
                self.assertEqual(remote.checked_dashboard_argv(target, argv), argv)
                wrong = argv.copy()
                wrong[wrong.index("-control-token-file") + 1] = str(target / "session-control-token.txt")
                with self.assertRaises(ValueError):
                    remote.checked_dashboard_argv(target, wrong)
                bad = argv.copy()
                bad[bad.index("-hosts-file") + 1] = str(records / (RUN_B + ".hosts.json"))
                with self.assertRaises(ValueError):
                    remote.checked_dashboard_argv(target, bad)
                replay = argv[:5] + ["-replay", str(target), "-receipt-file", str(records / (RUN_A + ".receipt.json")), "-hosts-file", str(hosts)]
                with self.assertRaises(ValueError):
                    remote.checked_dashboard_argv(target, replay)


class TokenAndFollowTests(unittest.TestCase):
    def test_default_never_opens_or_prints_credential(self):
        with mock.patch.object(demo, "regular") as path, contextlib.redirect_stdout(io.StringIO()) as output:
            demo.show_dashboard_token("not-opened", False)
        path.assert_not_called()
        self.assertEqual(output.getvalue(), "")

    def test_redirected_show_is_refused_before_any_credential_read(self):
        with mock.patch.object(demo, "regular") as path, contextlib.redirect_stdout(io.StringIO()), self.assertRaises(demo.DemoError):
            demo.show_dashboard_token("not-opened", True)
        path.assert_not_called()

    def test_explicit_tty_prints_once_and_never_writes_receipts(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "session-control-token.txt"
            value = base64.urlsafe_b64encode(b"P" * 32).rstrip(b"=").decode()
            path.write_text(value + "\n")
            output = io.StringIO()
            output.isatty = lambda: True
            with mock.patch.object(demo.os, "getuid", return_value=path.stat().st_uid, create=True), \
                    mock.patch.object(demo.stat, "S_IMODE", return_value=0o600), \
                    mock.patch.object(demo, "write_json") as writer, contextlib.redirect_stdout(output):
                demo.show_dashboard_token(path, True)
            self.assertEqual(output.getvalue().count(value), 1)
            self.assertIn("WARNING", output.getvalue())
            self.assertIn("END PRIVATE", output.getvalue())
            writer.assert_not_called()

    def test_follow_argv_and_positive_authentication_ranges(self):
        args = demo.dashboard_argv("/base/scenario-runs/scene/transferctl", "/base", "/base/scenario-runs/scene",
                                   follow=True, session_ttl="8h", session_idle_timeout="2h")
        self.assertEqual(args[args.index("-follow-dir") + 1], "/base")
        self.assertNotIn("-events", args)
        self.assertNotIn("-replay", args)
        self.assertEqual(args[args.index("-session-ttl") + 1], "8h")
        for invalid in ("0", "0h", "25h", "-1h", "12h;bad", "2.5h"):
            with self.subTest(value=invalid), self.assertRaises(demo.DemoError):
                demo.dashboard_argv("/base/transferctl", "/base", "/base", session_ttl=invalid)

    def test_alive_follow_process_is_reused_without_start_stop_or_receipt_write(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            target = base / "scenario-runs" / RUN_B
            tool = demo.Demo.__new__(demo.Demo)
            tool.work = base
            tool.dc = demo.Host("r1", "linux", "192.0.2.10", 53808, "capdemo", "127.0.0.1:9101", "http://127.0.0.1:9101", str(base))
            tool.args = argparse.Namespace(replay=None, verify_mac=False, show_token=False, session_ttl="480m", session_idle_timeout="2h")
            candidate, owner = mock.Mock(), mock.Mock()
            owner.work = base / "scenario-runs" / RUN_A
            owner.follow_v1 = True
            owner.remote.return_value = {"alive": True, "record": {"pid": 91, "argv": ["session", "-follow-dir", str(base)]}}
            tool.dashboard_runtime = mock.Mock(return_value=candidate)
            tool.dashboard_owner = mock.Mock(return_value=owner)
            with mock.patch.object(demo, "dashboard_target", return_value=(target, None)), \
                    mock.patch.object(demo, "dashboard_follow_pointer") as pointer, \
                    mock.patch.object(demo, "dashboard_ready") as ready, mock.patch.object(demo, "write_json") as writer, \
                    mock.patch.object(demo, "show_dashboard_token") as show, contextlib.redirect_stdout(io.StringIO()):
                result = tool.dashboard(session_id=RUN_B, live=True)
            self.assertTrue(result["reused"])
            self.assertEqual(result["pid"], 91)
            pointer.assert_called_once_with(base, RUN_B)
            owner.remote.assert_called_once_with(owner.dc, {"op": "status", "role": "dashboard"})
            candidate.remote.assert_not_called()
            ready.assert_called_once_with(owner)
            writer.assert_not_called()
            show.assert_called_once_with(base / "session-control-token.txt", False)

    def test_explicit_show_once_when_reusing_live_process_is_not_in_result(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            token = base / "session-control-token.txt"
            value = base64.urlsafe_b64encode(b"P" * 32).rstrip(b"=").decode()
            token.write_text(value + "\n")
            tool = demo.Demo.__new__(demo.Demo)
            tool.work = base
            tool.dc = demo.Host("r1", "linux", "192.0.2.10", 53808, "capdemo", "127.0.0.1:9101", "http://127.0.0.1:9101", str(base))
            tool.args = argparse.Namespace(replay=None, verify_mac=False, show_token=True)
            owner = mock.Mock(work=base / "scenario-runs" / RUN_A, follow_v1=True)
            owner.remote.return_value = {"alive": True, "record": {"pid": 91, "argv": ["session", "-follow-dir", str(base)]}}
            tool.dashboard_owner = mock.Mock(return_value=owner)
            tool.dashboard_runtime = mock.Mock()
            output = io.StringIO()
            output.isatty = lambda: True
            with mock.patch.object(demo, "dashboard_target", return_value=(base / "scenario-runs" / RUN_B, None)), \
                    mock.patch.object(demo, "dashboard_follow_pointer"), mock.patch.object(demo, "dashboard_ready"), \
                    mock.patch.object(demo.os, "getuid", return_value=token.stat().st_uid, create=True), \
                    mock.patch.object(demo.stat, "S_IMODE", return_value=0o600), \
                    mock.patch.object(demo, "write_json") as writer, contextlib.redirect_stdout(output):
                result = tool.dashboard(session_id=RUN_B, live=True)
            self.assertEqual(output.getvalue().count(value), 1)
            self.assertNotIn(value, json.dumps(result))
            writer.assert_not_called()

    def test_atomic_pointer_contains_only_schema_and_scenario_id(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            (base / "scenario-runs" / RUN_A).mkdir(parents=True)
            with mock.patch.object(demo, "private_dir", side_effect=Path), \
                    mock.patch.object(demo.enrollment, "atomic_bytes") as publish:
                demo.dashboard_follow_pointer(base, RUN_A)
            self.assertEqual(publish.call_args.args[0], base / "session-view-current.json")
            self.assertEqual(json.loads(publish.call_args.args[1]), {"schema": "capstone-session-follow-v1", "scenario_id": RUN_A})


if __name__ == "__main__":
    unittest.main()
