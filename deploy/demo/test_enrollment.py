"""Offline public enrollment and scenario tests. No SSH or host changes."""
import argparse
import base64
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

import demo
import enrollment as enroll


def registration(os_name="linux"):
    # Synthetic public bytes only; no private counterpart is generated/read.
    kind = b"ssh-ed25519"
    blob = struct.pack(">I", len(kind)) + kind + struct.pack(">I", 32) + bytes([17]) * 32
    line = kind.decode() + " " + base64.b64encode(blob).decode()
    return {"id": "r2" if os_name == "linux" else "r3", "host": "192.0.2.20" if os_name == "linux" else "192.0.2.30",
            "ssh_port": 40929, "os": os_name, "user": "capdemo", "workdir": "/home/capdemo/receiver/r2" if os_name == "linux" else r"C:\CapstoneDemo\receivers\r3",
            "receiver_port": 9101, "host_keys": [{"public_key": line, "fingerprint": enroll.public_key(line)[1]}]}


def dc_row():
    return {"id": "r1", "os": "linux", "ssh_host": "192.0.2.10", "ssh_port": 22,
            "ssh_user": "root", "receiver_listen": "127.0.0.1:9101", "public_url": "http://127.0.0.1:9101", "workdir": "/home/demo/dc/r1"}


class RegistrationTests(unittest.TestCase):
    def test_round_trip_linux_and_windows(self):
        for name in ("linux", "windows"):
            with self.subTest(os=name):
                data = registration(name)
                self.assertEqual(enroll.decode_registration(enroll.encode_registration(data)), data)

    def test_payload_tampering_without_checksum_is_rejected(self):
        code = enroll.encode_registration(registration())
        outer = json.loads(base64.b64decode(code[len(enroll.PREFIX):]))
        data = json.loads(base64.b64decode(outer["payload"]))
        data["host"] = "192.0.2.21"
        outer["payload"] = base64.b64encode(json.dumps(data).encode()).decode()
        corrupted = enroll.PREFIX + base64.b64encode(json.dumps(outer).encode()).decode()
        with self.assertRaisesRegex(ValueError, "corruption"):
            enroll.decode_registration(corrupted)

    def test_checksum_alone_is_not_authentication(self):
        data = registration()
        data["host"] = "192.0.2.21"
        self.assertEqual(enroll.decode_registration(enroll.encode_registration(data))["host"], "192.0.2.21")
        # A valid checksum cannot authorize a differing live key.
        with self.assertRaisesRegex(ValueError, "ALARM"):
            enroll.compare_scan(data, "")

    def test_duplicate_json_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            enroll.strict_json('{"version":1,"version":1}')

    def test_schema_counterexamples(self):
        variants = []
        for key, value in (("password", "placeholder"), ("private_key", "placeholder"), ("ssh_port", True),
                           ("receiver_port", 65536), ("host", "127.0.0.1"), ("id", "r1"),
                           ("user", "root"), ("workdir", "/home/capdemo/../elsewhere")):
            data = registration(); data[key] = value; variants.append(data)
        data = registration(); data["host_keys"] *= 2; variants.append(data)
        data = registration(); data["host_keys"][0]["fingerprint"] = "SHA256:bad"; variants.append(data)
        for number, data in enumerate(variants):
            with self.subTest(case=number), self.assertRaises(ValueError):
                enroll.encode_registration(data)

    def test_noncanonical_and_oversize_code_rejected(self):
        for value in ("", "CAPDEMO1:bad", "CAPDEMO1:" + "A" * enroll.MAX_CODE_BYTES):
            with self.subTest(value_size=len(value)), self.assertRaises(ValueError):
                enroll.decode_registration(value)

    def test_public_blob_algorithm_mismatch_rejected(self):
        line = registration()["host_keys"][0]["public_key"].replace("ssh-ed25519 ", "ssh-rsa ")
        with self.assertRaisesRegex(ValueError, "type mismatch"):
            enroll.public_key(line)

    def test_scan_exact_key_set_and_endpoint(self):
        data = registration(); line = data["host_keys"][0]["public_key"]
        scanned = "# public banner\n[192.0.2.20]:40929 " + line + "\n"
        self.assertEqual(enroll.compare_scan(data, scanned), [scanned.splitlines()[1]])
        self.assertEqual(enroll.scan_command(data)[0], "ssh-keyscan")
        for text in ("", scanned + scanned.splitlines()[1] + "\n", scanned.replace("192.0.2.20", "192.0.2.99")):
            with self.subTest(text_size=len(text)), self.assertRaises(ValueError):
                enroll.compare_scan(data, text)


class AtomicConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.hosts = self.base / "hosts.json"
        self.hosts.write_text(json.dumps({"hosts": [dc_row()]}), encoding="utf-8")
        self.validate = lambda doc: demo.validate_hosts(doc, require_all=False)

    def test_add_and_identical_repeat_preserve_other_host(self):
        row = enroll.host_row(registration())
        self.assertTrue(enroll.update_hosts(self.hosts, row, self.validate))
        first = self.hosts.read_bytes()
        self.assertFalse(enroll.update_hosts(self.hosts, row, self.validate))
        self.assertEqual(first, self.hosts.read_bytes())
        self.assertEqual(json.loads(first)["hosts"][0], dc_row())

    def test_conflicting_entry_is_not_overwritten(self):
        row = enroll.host_row(registration())
        enroll.update_hosts(self.hosts, row, self.validate)
        first = self.hosts.read_bytes(); row["ssh_user"] = "different"
        with self.assertRaisesRegex(ValueError, "different"):
            enroll.update_hosts(self.hosts, row, self.validate)
        self.assertEqual(first, self.hosts.read_bytes())

    def test_atomic_replace_failure_preserves_original_and_removes_temp(self):
        before = self.hosts.read_bytes()
        with mock.patch.object(enroll.os, "replace", side_effect=OSError("offline simulated write failure")):
            with self.assertRaises(OSError):
                enroll.update_hosts(self.hosts, enroll.host_row(registration()), self.validate)
        self.assertEqual(before, self.hosts.read_bytes())
        self.assertEqual([p.name for p in self.base.iterdir()], ["hosts.json"])

    def test_existing_enrollment_lock_is_not_removed(self):
        lock = self.hosts.with_name("hosts.json.enroll-lock"); lock.write_text("other owner")
        with self.assertRaisesRegex(ValueError, "another enrollment"):
            enroll.update_hosts(self.hosts, enroll.host_row(registration()), self.validate)
        self.assertEqual(lock.read_text(), "other owner")

    def test_host_key_mismatch_writes_nothing(self):
        path = self.base / "known_hosts.demo"
        with self.assertRaisesRegex(ValueError, "ALARM"):
            enroll.pin_known_hosts(path, registration(), "")
        self.assertFalse(path.exists())

    def test_pin_repeat_and_changed_pin_rejection(self):
        data = registration(); line = data["host_keys"][0]["public_key"]
        scanned = "[192.0.2.20]:40929 " + line + "\n"
        path = self.base / "known_hosts.demo"
        self.assertTrue(enroll.pin_known_hosts(path, data, scanned))
        self.assertFalse(enroll.pin_known_hosts(path, data, scanned))
        bad = copy.deepcopy(data); old = bad["host_keys"][0]["public_key"]
        blob = bytearray(base64.b64decode(old.split()[1])); blob[-1] ^= 1
        changed = old.split()[0] + " " + base64.b64encode(blob).decode()
        bad["host_keys"] = [{"public_key": changed, "fingerprint": enroll.public_key(changed)[1]}]
        before = path.read_bytes()
        with self.assertRaisesRegex(ValueError, "different host pin"):
            enroll.pin_known_hosts(path, bad, "[192.0.2.20]:40929 " + changed + "\n")
        self.assertEqual(before, path.read_bytes())

    def test_hashed_or_marker_pin_rejected(self):
        data = registration(); line = data["host_keys"][0]["public_key"]
        path = self.base / "known_hosts.demo"
        for endpoint in ("|1|publicfixture|publicfixture", "@cert-authority [192.0.2.20]:40929", "*.example.invalid"):
            path.write_text(endpoint + " " + line + "\n")
            before = path.read_bytes()
            with self.assertRaises(ValueError):
                enroll.pin_known_hosts(path, data, "[192.0.2.20]:40929 " + line + "\n")
            self.assertEqual(before, path.read_bytes())

    def test_symlink_paths_rejected_before_write(self):
        with mock.patch.object(Path, "is_symlink", return_value=True), self.assertRaises(ValueError):
            enroll.atomic_bytes(self.hosts, b"replacement")

    def test_root_and_capdemo_legacy_hosts_supported_but_check_requires_all(self):
        for user in ("root", "capdemo"):
            row = enroll.host_row(registration()); row["ssh_user"] = user
            self.assertEqual(self.validate({"hosts": [dc_row(), row]})[1].ssh_user, user)
        with self.assertRaises(demo.DemoError):
            demo.validate_hosts({"hosts": [dc_row()]})


class EnrollmentWorkflowTests(unittest.TestCase):
    def test_dry_run_has_no_files_or_commands(self):
        args = argparse.Namespace(registration=enroll.encode_registration(registration()), dry_run=True)
        with mock.patch.object(demo.subprocess, "run", side_effect=AssertionError("no command in preview")), mock.patch.object(demo, "regular", side_effect=AssertionError("no file reads")), context_stdout() as output:
            self.assertEqual(demo.enroll(args), 0)
        self.assertTrue(json.loads(output.getvalue())["dry_run"])

    def test_mismatched_live_key_never_installs_pins_or_hosts(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory); hosts = base / "hosts.json"; hosts.write_text(json.dumps({"hosts": [dc_row()]}))
            config = base / "dc.conf"; config.write_text("{}")
            before = hosts.read_bytes()
            args = argparse.Namespace(registration=enroll.encode_registration(registration()), dry_run=False, hosts=str(hosts),
                                      mtu_config=str(config), mtu_sudo=False, known_hosts=str(base / "known_hosts.demo"), identity_public=str(base / "dedicated.pub"))
            with mock.patch.object(demo.Demo, "ensure_dc"), mock.patch.object(demo, "private_dir", side_effect=lambda p: Path(p)), \
                 mock.patch.object(demo.os, "geteuid", return_value=0, create=True), \
                 mock.patch.object(demo.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")) as runner:
                with self.assertRaisesRegex(ValueError, "ALARM"):
                    demo.enroll(args)
                self.assertEqual(runner.call_count, 1)
            self.assertEqual(before, hosts.read_bytes())
            self.assertFalse((base / "known_hosts.demo").exists())

    def test_successful_enroll_and_mtu_failure_hosts_transaction(self):
        for mtu_code in (0, 20):
            with self.subTest(mtu_code=mtu_code), tempfile.TemporaryDirectory() as directory:
                base = Path(directory); hosts = base / "hosts.json"; hosts.write_text(json.dumps({"hosts": [dc_row()]}))
                config = base / "dc.conf"; config.write_text("{}")
                data = registration(); key = data["host_keys"][0]["public_key"]
                args = argparse.Namespace(registration=enroll.encode_registration(data), dry_run=False, hosts=str(hosts), mtu_config=str(config),
                                          mtu_sudo=True, known_hosts=str(base / "known_hosts.demo"), identity_public=str(base / "dedicated.pub"))
                calls = []
                def runner(argv, **kwargs):
                    calls.append(argv)
                    if argv[0] == "ssh-keyscan":
                        return subprocess.CompletedProcess(argv, 0, "[192.0.2.20]:40929 " + key + "\n", "")
                    self.assertEqual(argv[:4], ["sudo", "-n", "--", "bash"])
                    self.assertNotIn(data["host"], argv)  # target comes from the public config file.
                    return subprocess.CompletedProcess(argv, mtu_code, "public offline MTU result", "")
                with mock.patch.object(demo.Demo, "ensure_dc"), mock.patch.object(demo.Demo, "read_only", return_value={"ok": True, "os": "linux"}) as check, \
                     mock.patch.object(demo, "SSHTransport"), mock.patch.object(demo, "private_dir", side_effect=lambda p: Path(p)), \
                     mock.patch.object(demo.os, "geteuid", return_value=1000, create=True), mock.patch.object(demo.os, "O_NOFOLLOW", 0, create=True), \
                     mock.patch.object(demo.subprocess, "run", side_effect=runner), context_stdout():
                    if mtu_code:
                        with self.assertRaisesRegex(demo.DemoError, "MTU setup failed"):
                            demo.enroll(args)
                    else:
                        self.assertEqual(demo.enroll(args), 0)
                self.assertEqual(check.call_count, 1)
                self.assertEqual(len(calls), 2)
                rows = json.loads(hosts.read_text())["hosts"]
                self.assertEqual(len(rows), 1 if mtu_code else 2)
                self.assertTrue((base / "known_hosts.demo").exists())
                self.assertEqual(len(list((base / "enroll-evidence").glob("*.receipt.json"))), 0 if mtu_code else 1)

    def test_user_policy_changes_only_current_user_and_skips_same(self):
        script = demo.WINDOWS_USER_POLICY
        self.assertIn("if($before -eq 'RemoteSigned'){$state='unchanged'}", script)
        self.assertIn("Set-ExecutionPolicy -Scope CurrentUser", script)
        self.assertNotIn("-Scope LocalMachine", script)
        self.assertNotIn("Start-Service", script)

    def test_parser_sources_and_sudo_are_explicit(self):
        common = ["--hosts", "hosts.json", "--known-hosts", "known_hosts.demo", "--identity-public", "dedicated.pub", "--dist", "dist"]
        args = demo.parser().parse_args(common + ["scenario", "kill-r3", "--source", "public.bin", "--nats-server", "nats-server", "--after-chunks", "4"])
        self.assertEqual((args.source, args.after_chunks, args.scenario), ("public.bin", 4, "kill-r3"))
        args = demo.parser().parse_args(common + ["enroll", "CAPDEMO1:fixture", "--mtu-config", "dc.conf", "--mtu-sudo", "--dry-run"])
        self.assertTrue(args.mtu_sudo and args.dry_run)


class ScenarioTests(unittest.TestCase):
    def report(self, scenario="kill-r3", effective=True):
        return {"run": {"fault_effective": effective, "coordinator_returncode": 1 if scenario == "kill-r3" else 0},
                "lanes": {rid: {"status": "FAIL" if rid == "r3" and scenario == "kill-r3" else "PASS",
                                "lane_summary": {"reason": "receiver_unreachable" if rid == "r3" else ""}} for rid in demo.IDS}}

    def test_expected_fault_checks_healthy_lanes_and_effective_flag(self):
        self.assertTrue(demo.scenario_expected(self.report(), "kill-r3"))
        for field in ("ineffective", "healthy_failed", "wrong_reason", "no_summary"):
            report = self.report()
            if field == "ineffective": report["run"]["fault_effective"] = False
            if field == "healthy_failed": report["lanes"]["r1"]["status"] = "FAIL"
            if field == "wrong_reason": report["lanes"]["r3"]["lane_summary"]["reason"] = "chunks_exhausted_attempts"
            if field == "no_summary": report["lanes"]["r3"]["lane_summary"] = None
            with self.subTest(field=field): self.assertFalse(demo.scenario_expected(report, "kill-r3"))

    def test_normal_and_malicious_require_three_passes(self):
        for name in ("normal", "malicious"):
            self.assertTrue(demo.scenario_expected(self.report(name), name))
            bad = self.report(name); bad["lanes"]["r2"]["status"] = "FAIL"
            self.assertFalse(demo.scenario_expected(bad, name))

    def test_session_directory_script_preserves_old_files_and_has_no_delete(self):
        self.assertNotIn("unlink", demo.SCENARIO_DIR_LINUX)
        self.assertNotIn("Remove-Item", demo.SCENARIO_DIR_WINDOWS)
        self.assertIn("SetAccessControl", demo.SCENARIO_DIR_WINDOWS)
        self.assertNotIn("r3.private.json", demo.SCENARIO_DIR_LINUX + demo.SCENARIO_DIR_WINDOWS)

    def test_full_scenario_order_source_precedence_and_cleanup(self):
        for source_option in ("explicit", "environment"):
            with self.subTest(source=source_option), tempfile.TemporaryDirectory() as directory:
                base = Path(directory); source = base / "public.bin"; source.write_bytes(b"public fixture")
                (base / "nats-server").write_bytes(b"public executable fixture, never executed")
                (base / "push-receipt.json").write_text("{}")
                child_path = base / "child"; child_path.mkdir()
                child = mock.Mock(); child.work = child_path
                child.hosts = demo.validate_hosts({"hosts": [dc_row(), enroll.host_row(registration()), enroll.host_row(registration("windows"))]})
                phases = []
                for phase in ("push", "keygen", "prepare", "start_receivers", "run", "verify", "stop", "collect"):
                    def action(phase=phase, **kwargs):
                        phases.append(phase)
                        if phase == "push": (child_path / "push-receipt.json").write_text("{}")
                        if phase == "run": (child_path / "run-receipt.json").write_text(json.dumps({"fault_effective": True}))
                        if phase == "verify": (child_path / "demo-report.json").write_text(json.dumps(self.report()))
                        return 1 if phase in ("run", "verify") else 0
                    getattr(child, phase).side_effect = action
                args = argparse.Namespace(source=str(source) if source_option == "explicit" else None, nats_server=str(base / "nats-server"), scenario="kill-r3", after_chunks=4)
                parent = mock.Mock(); parent.work = base; parent.args = args; parent.hosts = child.hosts
                def new_child(values): child.args = values; return child
                with mock.patch.dict(os.environ, {"SRC": str(source) if source_option == "environment" else str(base / "must-not-be-used")}), \
                     mock.patch.object(demo, "Demo", side_effect=new_child), mock.patch.object(demo, "private_dir", side_effect=lambda p: Path(p)), \
                     mock.patch.object(demo.os, "O_NOFOLLOW", 0, create=True), \
                     mock.patch.object(demo, "create_scenario_directory", side_effect=lambda tool, host, name: dict(vars(host))), context_stdout() as output:
                    self.assertEqual(demo.run_scenario(parent), 0)
                self.assertEqual(phases, ["push", "keygen", "prepare", "start_receivers", "run", "verify", "stop", "collect"])
                child.stop.assert_called_once_with(keep_dashboard=True)
                self.assertEqual(child.args.source, str(source))
                self.assertTrue(child.args.kill_receiver == "r3" and not child.args.malicious_agent)
                self.assertIn("scenario fault_effective=true", output.getvalue())
                self.assertEqual((base / "push-receipt.json").read_text(), "{}")
                receipts = list((base / "scenario-records").glob("*.receipt.json")); self.assertEqual(len(receipts), 1)
                self.assertTrue(json.loads(receipts[0].read_text())["expected_outcome"])

    def test_failed_run_still_stops_collects_and_prints_ineffective_fault(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory); (base / "nats-server").write_bytes(b"public test executable not run")
            child_path = base / "child"; child_path.mkdir()
            child = mock.Mock(); child.work = child_path; child.hosts = []
            child.push.side_effect = lambda: (child_path / "push-receipt.json").write_text("{}")
            def failed_run():
                (child_path / "run-receipt.json").write_text(json.dumps({"fault_effective": False}))
                raise demo.DemoError("fault was not effective")
            child.run.side_effect = failed_run
            args = argparse.Namespace(source=None, nats_server=str(base / "nats-server"), scenario="kill-r3", after_chunks=4)
            parent = mock.Mock(); parent.work = base; parent.args = args; parent.hosts = []
            def new_child(values): child.args = values; return child
            with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(demo, "Demo", side_effect=new_child), \
                 mock.patch.object(demo, "private_dir", side_effect=lambda p: Path(p)), mock.patch.object(demo.os, "O_NOFOLLOW", 0, create=True), context_stdout() as output:
                self.assertEqual(demo.run_scenario(parent), 20)
            child.stop.assert_called_once(); child.collect.assert_called_once(); child.verify.assert_not_called()
            self.assertIn("scenario fault_effective=false", output.getvalue())


def context_stdout():
    return mock.patch("sys.stdout", new_callable=io.StringIO)


if __name__ == "__main__":
    unittest.main()
