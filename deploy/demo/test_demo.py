"""Offline tests; no SSH, sockets, Go programs, or server processes are run."""

import base64
import hashlib
import io
import json
from pathlib import Path
import tempfile
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

import demo
import check_static


def host_document():
    return {"hosts": [
        {"id": "r1", "os": "linux", "ssh_host": "192.0.2.10",
         "ssh_port": 22, "ssh_user": "demo", "receiver_listen": "127.0.0.1:29101",
         "public_url": "http://127.0.0.1:29101", "workdir": "/home/demo/demo-deploy"},
        {"id": "r2", "os": "linux", "ssh_host": "192.0.2.20",
         "ssh_port": 2222, "ssh_user": "demo", "receiver_listen": "0.0.0.0:29102",
         "public_url": "http://192.0.2.20:29102", "workdir": "/home/demo/demo-deploy"},
        {"id": "r3", "os": "windows", "ssh_host": "198.51.100.30",
         "ssh_port": 22, "ssh_user": "DemoUser", "receiver_listen": "0.0.0.0:29103",
         "public_url": "http://198.51.100.30:29103", "workdir": "C:\\Demo Deploy\\receiver\\r3"},
    ]}


def public_rings():
    # These deterministic bytes are public test data, never a generated private key.
    return [{"version": 1, "generation": 1, "keys": [{
        "key_id": rid + "-key", "receiver_id": rid,
        "public_key": base64.b64encode(bytes([index]) * 32).decode().rstrip("="),
        "activated_at": "2020-01-01T00:00:00Z", "expires_at": "2100-01-01T00:00:00Z",
        "status": "active",
    }]} for index, rid in enumerate(("r1", "r2", "r3"), 1)]


class HostsTests(unittest.TestCase):
    def reject(self, change):
        document = host_document()
        change(document)
        with self.assertRaises(demo.DemoError):
            demo.validate_hosts(document)

    def test_valid_mixed_os_inventory(self):
        hosts = demo.validate_hosts(host_document())
        self.assertEqual([h.id for h in hosts], ["r1", "r2", "r3"])
        self.assertEqual(hosts[2].os, "windows")

    def test_file_loader(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "hosts.json"
            path.write_text(json.dumps(host_document()), encoding="utf-8")
            self.assertEqual(len(demo.load_hosts(path)), 3)

    def test_shipped_template_is_valid_after_account_fill(self):
        document = json.loads((Path(__file__).parent / 'hosts.example.json').read_text(encoding='utf-8'))
        for row in document['hosts']:
            row['ssh_user'] = 'demo'
        hosts = demo.validate_hosts(document)
        self.assertEqual([h.os for h in hosts], ['linux', 'linux', 'windows'])
        self.assertEqual(hosts[2].workdir, r'C:\CapstoneDemo\receivers\r3')

    def test_readonly_check_rejects_old_python_before_any_files(self):
        fake_sys = SimpleNamespace(platform='linux', version_info=(3,8))
        fake_os = SimpleNamespace()
        with mock.patch.dict(sys.modules, {'sys': fake_sys, 'os': fake_os}):
            with self.assertRaisesRegex(AssertionError, 'Python 3.9'):
                exec(compile(demo.READONLY_LINUX, '<readonly-offline-test>', 'exec'), {})

    def test_readonly_check_rejects_missing_pidfd_before_any_files(self):
        fake_sys = SimpleNamespace(platform='linux', version_info=(3,11))
        fake_os = SimpleNamespace()
        with mock.patch.dict(sys.modules, {'sys': fake_sys, 'os': fake_os}):
            with self.assertRaisesRegex(AssertionError, 'pidfd'):
                exec(compile(demo.READONLY_LINUX, '<readonly-offline-test>', 'exec'), {})

    def test_duplicate_receiver_id(self):
        self.reject(lambda d: d["hosts"][1].update(id="r1"))

    def test_missing_lane(self):
        self.reject(lambda d: d["hosts"].pop())

    def test_extra_lane(self):
        self.reject(lambda d: d["hosts"].append(dict(d["hosts"][1], id="r4")))

    def test_production_sg_role_rejected(self):
        self.reject(lambda d: d["hosts"][1].update(id="sg"))

    def test_unknown_field_cannot_supply_credentials(self):
        self.reject(lambda d: d["hosts"][1].update(password="test-placeholder"))

    def test_username_shell_injection(self):
        self.reject(lambda d: d["hosts"][1].update(ssh_user="demo;exit"))

    def test_unknown_os(self):
        self.reject(lambda d: d["hosts"][2].update(os="darwin"))

    def test_invalid_ssh_ports(self):
        for value in (0, 65536, True, "22"):
            with self.subTest(value=value):
                self.reject(lambda d: d["hosts"][1].update(ssh_port=value))

    def test_nonliteral_ssh_address(self):
        self.reject(lambda d: d["hosts"][1].update(ssh_host="receiver.example.invalid"))

    def test_public_url_address_must_match_receiver(self):
        self.reject(lambda d: d["hosts"][1].update(public_url="http://192.0.2.99:29102"))

    def test_public_url_credentials(self):
        self.reject(lambda d: d["hosts"][1].update(public_url="http://user:test-placeholder@192.0.2.20:29102"))

    def test_public_url_query_and_path(self):
        for suffix in ("/other", "?token=test-placeholder", "#fragment"):
            with self.subTest(suffix=suffix):
                self.reject(lambda d: d["hosts"][1].update(public_url="http://192.0.2.20:29102" + suffix))

    def test_r1_requires_loopback_receiver(self):
        self.reject(lambda d: d["hosts"][0].update(receiver_listen="0.0.0.0:29101"))

    def test_r1_url_requires_loopback(self):
        self.reject(lambda d: d["hosts"][0].update(public_url="http://192.0.2.10:29101"))

    def test_receiver_ports_must_match(self):
        self.reject(lambda d: d["hosts"][1].update(receiver_listen="0.0.0.0:29199"))

    def test_remote_addresses_must_be_distinct(self):
        self.reject(lambda d: d["hosts"][2].update(
            ssh_host="192.0.2.20", public_url="http://192.0.2.20:29103"))

    def test_remote_loopback_rejected(self):
        self.reject(lambda d: d["hosts"][1].update(
            ssh_host="127.0.0.2", public_url="http://127.0.0.2:29102"))

    def test_linux_workdir_must_be_absolute_dedicated_path(self):
        for value in ("relative/demo", "/", "/home/demo/../other", "/home/demo/demo;exit"):
            with self.subTest(value=value):
                self.reject(lambda d: d["hosts"][1].update(workdir=value))

    def test_windows_workdir_must_be_drive_absolute(self):
        for value in ("relative\\demo", "C:demo", "\\\\server\\share\\demo", "C:\\Demo\\..\\other"):
            with self.subTest(value=value):
                self.reject(lambda d: d["hosts"][2].update(workdir=value))


class HashTests(unittest.TestCase):
    def test_matching_sha256(self):
        expected = {"receiver.exe": "a" * 64, "agent.exe": "b" * 64}
        self.assertIsNone(demo.check_hashes(dict(expected), expected))

    def test_mismatch_is_fatal(self):
        with self.assertRaises(demo.DemoError):
            demo.check_hashes({"receiver": "b" * 64}, {"receiver": "a" * 64})

    def test_missing_file_is_fatal(self):
        with self.assertRaises(demo.DemoError):
            demo.check_hashes({}, {"receiver": "a" * 64})

    def test_extra_file_is_fatal(self):
        with self.assertRaises(demo.DemoError):
            demo.check_hashes({"receiver": "a" * 64, "other": "b" * 64}, {"receiver": "a" * 64})


class PublicKeyringTests(unittest.TestCase):
    def test_public_records_merge_without_private_material(self):
        merged = demo.validate_public_ring(public_rings(), ["r1", "r2", "r3"])
        self.assertEqual({k["receiver_id"] for k in merged["keys"]}, {"r1", "r2", "r3"})
        self.assertNotIn("private_key", json.dumps(merged))

    def test_public_record_without_revoked_at_is_accepted(self):
        merged = demo.validate_public_ring(public_rings(), ["r1", "r2", "r3"])
        self.assertTrue(all("revoked_at" not in row for row in merged["keys"]))

    def test_go_zero_revoked_at_is_accepted_without_losing_other_checks(self):
        rings = public_rings()
        for ring in rings:
            ring["keys"][0]["revoked_at"] = "0001-01-01T00:00:00Z"
        merged = demo.validate_public_ring(rings, ["r1", "r2", "r3"])
        self.assertTrue(all(row["revoked_at"] == "0001-01-01T00:00:00Z" for row in merged["keys"]))
        rings[0]["keys"][0]["status"] = "revoked"
        with self.assertRaises(demo.DemoError):
            demo.validate_public_ring(rings, ["r1", "r2", "r3"])

    def test_nonzero_or_noncanonical_revoked_at_is_rejected(self):
        for value in ("2026-10-17T00:00:00Z", "0001-01-01T00:00:00+00:00", "", None, 0):
            with self.subTest(revoked_at=value):
                self.reject(lambda rings: rings[0]["keys"][0].update(revoked_at=value))

    def test_zero_revoked_at_does_not_admit_private_field(self):
        self.reject(lambda rings: rings[0]["keys"][0].update(
            revoked_at="0001-01-01T00:00:00Z", private_key="test-placeholder"))

    def reject(self, mutate):
        rings = public_rings()
        mutate(rings)
        with self.assertRaises(demo.DemoError):
            demo.validate_public_ring(rings, ["r1", "r2", "r3"])

    def test_private_field_is_rejected(self):
        self.reject(lambda rings: rings[0]["keys"][0].update(private_key="test-placeholder"))

    def test_missing_receiver_is_rejected(self):
        self.reject(lambda rings: rings.pop())

    def test_duplicate_receiver_is_rejected(self):
        self.reject(lambda rings: rings[1]["keys"][0].update(receiver_id="r1"))

    def test_duplicate_key_id_is_rejected(self):
        self.reject(lambda rings: rings[1]["keys"][0].update(key_id="r1-key"))

    def test_wrong_x25519_size_is_rejected(self):
        self.reject(lambda rings: rings[0]["keys"][0].update(public_key="YQ"))

    def test_invalid_base64_is_rejected(self):
        self.reject(lambda rings: rings[0]["keys"][0].update(public_key="invalid!"))

    def test_revoked_public_record_is_rejected(self):
        self.reject(lambda rings: rings[0]["keys"][0].update(status="revoked"))

    def test_expired_public_record_is_rejected(self):
        self.reject(lambda rings: rings[0]["keys"][0].update(expires_at="2021-01-01T00:00:00Z"))


class ArgvTests(unittest.TestCase):
    def setUp(self):
        self.hosts = demo.validate_hosts(host_document())
        self.work = "/home/demo/demo-deploy"

    def assert_secret_files(self, argv):
        demo.validate_argv(argv)
        self.assertIn("-secret-file", argv)
        self.assertNotIn("dev-secret", argv)
        self.assertNotIn("-secret", argv)
        value = argv[argv.index("-secret-file") + 1]
        self.assertTrue(value.endswith("transfer-secret.txt"))

    def test_sender_loopback_and_keyring_arguments(self):
        argv = demo.sender_argv(self.work + "/sender", self.work,
                                ["r1", "r2", "r3"], ["r1-key", "r2-key", "r3-key"])
        self.assert_secret_files(argv)
        self.assertEqual(argv[argv.index("-receiver-id") + 1], "r1,r2,r3")
        self.assertIn("-receiver-public-keyring", argv)
        self.assertIn("-manifest-out", argv)
        self.assertEqual(argv[argv.index("-listen") + 1], "127.0.0.1:29000")

    def test_receivers_use_host_native_paths(self):
        for host in self.hosts:
            with self.subTest(host=host.id):
                argv = demo.receiver_argv(host)
                self.assert_secret_files(argv)
                self.assertEqual(argv[argv.index("-listen") + 1], host.receiver_listen)
                self.assertIn("-receiver-private-keyring", argv)
                self.assertIn("-manifest", argv)
                self.assertIn("-ledger", argv)
                self.assertEqual(argv[0], demo.fpath(host, "receiver.exe" if host.os == "windows" else "receiver"))

    def test_receiver_write_limit_equals_all_agent_workers(self):
        self.assertEqual(demo.max_receiver_writes(), 8)
        for host in self.hosts:
            with self.subTest(receiver=host.id):
                argv = demo.receiver_argv(host)
                self.assertEqual(argv.count("-max-concurrent-writes"), 1)
                self.assertEqual(int(argv[argv.index("-max-concurrent-writes") + 1]),
                                 len(demo.AGENT_IDS) * demo.AGENT_WORKERS)

    def test_receiver_write_limit_and_agent_argv_share_worker_configuration(self):
        with mock.patch.object(demo, "AGENT_IDS", ("a1", "a2", "a3")), \
                mock.patch.object(demo, "AGENT_WORKERS", 3):
            self.assertEqual(demo.max_receiver_writes(), 9)
            receiver = demo.receiver_argv(self.hosts[1])
            self.assertEqual(receiver[receiver.index("-max-concurrent-writes") + 1], "9")
            agent = demo.agent_argv(self.work + "/agent", self.work, "a1", "nats://127.0.0.1:29222")
            self.assertEqual(agent[agent.index("-workers") + 1], "3")

    def test_ordinary_agent_has_no_tamper(self):
        argv = demo.agent_argv(self.work + "/agent", self.work, "a1", "nats://127.0.0.1:29222")
        demo.validate_argv(argv)
        self.assertNotIn("dev-secret", argv)
        self.assertNotIn("-secret", argv)
        if "-tamper-rate" in argv:
            self.assertEqual(argv[argv.index("-tamper-rate") + 1], "0")

    def test_only_last_agent_may_be_malicious(self):
        argv = demo.agent_argv(self.work + "/agent", self.work, "a4", "nats://127.0.0.1:29222", malicious=True)
        demo.validate_argv(argv)
        self.assertNotIn("dev-secret", argv)
        self.assertNotIn("-secret", argv)
        self.assertEqual(argv[argv.index("-tamper-rate") + 1], "1")
        with self.assertRaises(demo.DemoError):
            demo.agent_argv(self.work + "/agent", self.work, "a1", "nats://127.0.0.1:29222", malicious=True)

    def test_coordinator_lane_urls_and_mode(self):
        argv = demo.coordinator_argv(self.work + "/coordinator", self.work, self.hosts, "nats://127.0.0.1:29222")
        self.assert_secret_files(argv)
        self.assertEqual(argv[argv.index("-mode") + 1], "dual-trust-adaptive")
        receivers = argv[argv.index("-receivers") + 1]
        self.assertEqual(receivers, ",".join(h.id + "=" + h.public_url for h in self.hosts))

    def test_demo_sets_explicit_receiver_upload_budgets_for_every_agent(self):
        budgets = {"-upload-dial-timeout": "3s", "-upload-response-header-timeout": "10s",
                   "-upload-timeout": "20s"}
        for aid in demo.AGENT_IDS:
            argv = demo.agent_argv(self.work + "/agent", self.work, aid, "nats://127.0.0.1:29222")
            for flag, value in budgets.items():
                with self.subTest(agent=aid, flag=flag):
                    self.assertEqual(argv.count(flag), 1)
                    self.assertEqual(argv[argv.index(flag) + 1], value)
            self.assertNotIn("-http-timeout", argv, "Sender download budget must keep its existing default")
            demo.validate_argv(argv)

    def test_demo_sets_lane_cap_without_changing_trust_or_global_budget_flags(self):
        argv = demo.coordinator_argv(self.work + "/coordinator", self.work, self.hosts, "nats://127.0.0.1:29222")
        self.assertEqual(argv.count("-max-in-flight-per-lane"), 1)
        self.assertEqual(argv[argv.index("-max-in-flight-per-lane") + 1], "3")
        for flag in ("-lease-timeout", "-max-attempts", "-receiver-unreachable-timeout", "-max-in-flight"):
            self.assertNotIn(flag, argv)
        self.assertEqual(argv[argv.index("-mode") + 1], "dual-trust-adaptive")

    def test_inline_secret_flags_are_rejected(self):
        for flag in ("-secret", "-password", "-nats-password", "-nats-token", "-auth-secret"):
            for argv in (["receiver", flag, "test-placeholder"], ["receiver", flag + "=test-placeholder"]):
                with self.subTest(argv=argv), self.assertRaises(demo.DemoError):
                    demo.validate_argv(argv)

    def test_public_demo_value_never_appears_in_argv(self):
        with self.assertRaises(demo.DemoError):
            demo.validate_argv(["receiver", "-secret-file", "dev-secret"])


class SSHTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        folder = Path(self.temp.name)
        self.known = folder / "pinned_known_hosts"
        self.public = folder / "demo_identity.pub"
        # Public, synthetic offline fixtures. No SSH process consumes them.
        self.known.write_text("192.0.2.20 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n", encoding="utf-8")
        self.public.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA offline-public\n", encoding="utf-8")
        self.known.chmod(0o600)
        self.public.chmod(0o600)
        self.runner = mock.Mock(side_effect=AssertionError("offline test attempted command execution"))
        self.transport = demo.SSHTransport(self.known, self.public, runner=self.runner)
        self.host = demo.validate_hosts(host_document())[1]

    def assert_pinned(self, argv):
        joined = "\n".join(argv)
        self.assertIn("StrictHostKeyChecking=yes", joined)
        self.assertIn("UserKnownHostsFile=" + str(self.known.resolve()), joined)
        self.assertIn("IdentityFile=" + str(self.public.resolve()), joined)
        self.assertIn("IdentitiesOnly=yes", joined)
        self.assertIn("BatchMode=yes", joined)
        self.assertIn("PasswordAuthentication=no", joined)
        self.assertIn("KbdInteractiveAuthentication=no", joined)
        self.assertIn("ForwardAgent=no", joined)
        self.assertIn("GlobalKnownHostsFile=/dev/null", joined)
        self.assertIn("-F", argv)
        self.assertEqual(argv[argv.index("-F") + 1], "/dev/null")
        self.runner.assert_not_called()

    def test_ssh_uses_pinned_agent_identity(self):
        argv = self.transport.ssh_argv(self.host, "printf readonly")
        self.assert_pinned(argv)
        self.assertEqual(argv[argv.index("-p") + 1], "2222")
        self.assertIn("demo@192.0.2.20", argv)
        self.assertEqual(argv[-1], "printf readonly")

    def test_scp_uses_same_pinned_policy(self):
        argv = self.transport.scp_argv(self.host, [self.public], self.host.workdir)
        self.assert_pinned(argv)
        self.assertEqual(argv[argv.index("-P") + 1], "2222")
        self.assertNotIn("-r", argv)

    def test_public_identity_only(self):
        with self.assertRaises(demo.DemoError):
            demo.SSHTransport(self.known, Path(self.temp.name) / "identity", runner=self.runner)


class TransportFailureTests(unittest.TestCase):
    """Exercise all remote call sites with injected results; never invoke SSH."""

    def setUp(self):
        self.host = demo.validate_hosts(host_document())[2]
        self.tool = demo.Demo.__new__(demo.Demo)
        self.tool.work = Path("/offline/demo-dc")
        self.tool.local = None
        self.tool.transport = SimpleNamespace(
            ssh_argv=mock.Mock(return_value=["ssh", "offline-argv-marker-never-echo"]),
            execute_result=mock.Mock(side_effect=AssertionError("no transport result configured")),
            execute=mock.Mock(side_effect=AssertionError("remote JSON calls must use execute_result")),
        )
        self.request = {"op": "status", "role": "receiver",
                        "offline_payload_marker": "offline-request-marker-never-echo"}
        self.expected_hashes = {"remote_windows.ps1": "a" * 64}

    def inject(self, returncode, stdout, stderr):
        self.tool.transport.execute_result.reset_mock()
        self.tool.transport.execute_result.side_effect = None
        self.tool.transport.execute_result.return_value = (returncode, stdout, stderr)

    def invoke(self, entry):
        if entry == "remote":
            receipt = {"hosts": {self.host.id: self.expected_hashes}}
            with mock.patch.object(self.tool, "read_only") as readonly, \
                    mock.patch.object(self.tool, "bootstrap_hashes") as bootstrap, \
                    mock.patch.object(demo, "read_json", return_value=receipt):
                try:
                    return self.tool.remote(self.host, dict(self.request))
                finally:
                    readonly.assert_called_once_with(self.host)
                    bootstrap.assert_called_once_with(self.host, self.expected_hashes)
        if entry == "read_only":
            return self.tool.read_only(self.host, ["receiver.exe"], port=29103)
        if entry == "bootstrap_hashes":
            return self.tool.bootstrap_hashes(self.host, self.expected_hashes)
        self.fail("unknown offline entry")

    @staticmethod
    def progress_xml():
        return ('#< CLIXML\n<Objs Version="1.1.0.1" '
                'xmlns="http://schemas.microsoft.com/powershell/2004/04">'
                '<Obj S="progress"><MS><PR N="Record">'
                '<AV>offline progress noise must disappear</AV>'
                '</PR></MS></Obj></Objs>')

    @classmethod
    def mixed_error_xml(cls):
        return ('ordinary stderr before\n#< CLIXML\n'
                '<Objs Version="1.1.0.1" '
                'xmlns="http://schemas.microsoft.com/powershell/2004/04">'
                '<Obj S="progress"><MS><PR N="Record">'
                '<AV>offline progress noise must disappear</AV>'
                '</PR></MS></Obj>'
                '<S S="Error">offline native error one_x000D__x000A_'
                'offline native error two</S>'
                '<S S="Warning">offline warning &amp; detail</S>'
                '</Objs>\nordinary stderr after')

    def assert_not_echoed(self, message):
        self.assertNotIn("offline-request-marker-never-echo", message)
        self.assertNotIn("offline-argv-marker-never-echo", message)
        self.tool.transport.execute.assert_not_called()
        self.tool.transport.execute_result.assert_called_once()

    def failure_json(self, entry):
        operation = "status" if entry == "remote" else entry
        failure = {"ok": False, "error": "Win32Exception",
                   "reason": "offline native reason preserved"}
        for returncode in (20, 0):
            with self.subTest(returncode=returncode):
                self.inject(returncode, json.dumps(failure), self.progress_xml())
                with self.assertRaises(demo.DemoError) as caught:
                    self.invoke(entry)
                message = str(caught.exception)
                self.assertEqual(message, f"r3 {operation} failed: Win32Exception: offline native reason preserved")
                self.assertNotIn("CLIXML", message)
                self.assertNotIn("progress", message)
                self.assert_not_echoed(message)

    def opaque_failure(self, entry):
        operation = "status" if entry == "remote" else entry
        for stderr in ("ordinary stderr only", self.mixed_error_xml()):
            with self.subTest(stderr_kind="CLIXML" if "CLIXML" in stderr else "plain"):
                self.inject(20, "offline stdout is not JSON", stderr)
                with self.assertRaises(demo.DemoError) as caught:
                    self.invoke(entry)
                message = str(caught.exception)
                self.assertTrue(message.startswith(f"r3 {operation} failed:"))
                self.assertIn("offline stdout is not JSON", message)
                if "CLIXML" in stderr:
                    for expected in ("ordinary stderr before", "ordinary stderr after",
                                     "offline native error one\noffline native error two",
                                     "offline warning & detail"):
                        self.assertIn(expected, message.replace("\r\n", "\n"))
                    for noise in ("#< CLIXML", "<Objs", "_x000D_", "_x000A_", "offline progress noise"):
                        self.assertNotIn(noise, message)
                else:
                    self.assertIn(stderr, message)
                self.assert_not_echoed(message)

    def bounded_failure(self, entry):
        stderr = " \nOFFLINE_STDERR_HEAD" + "e" * 2200 + "offline stderr tail \n"
        stdout = " \nOFFLINE_STDOUT_HEAD" + "o" * 2200 + "offline stdout tail \n"
        self.inject(20, stdout, stderr)
        with self.assertRaises(demo.DemoError) as caught:
            self.invoke(entry)
        message = str(caught.exception)
        self.assertIn(stderr.strip()[-2000:], message)
        self.assertIn(stdout.strip()[-2000:], message)
        self.assertNotIn("OFFLINE_STDERR_HEAD", message)
        self.assertNotIn("OFFLINE_STDOUT_HEAD", message)
        self.assert_not_echoed(message)

    def success(self, entry):
        if entry == "bootstrap_hashes":
            response = dict(self.expected_hashes)
        elif entry == "read_only":
            response = {"ok": True, "os": self.host.os, "workdir": self.host.workdir, "port": 29103}
        else:
            response = {"ok": True, "role": "receiver", "alive": True}
        self.inject(0, json.dumps(response), self.progress_xml())
        result = self.invoke(entry)
        if entry == "bootstrap_hashes":
            self.assertIsNone(result)
        else:
            self.assertEqual(result, response)
        self.tool.transport.execute.assert_not_called()
        self.tool.transport.execute_result.assert_called_once()

    def test_remote_failure_json_retains_error_and_reason(self):
        self.failure_json("remote")

    def test_readonly_failure_json_retains_error_and_reason(self):
        self.failure_json("read_only")

    def test_bootstrap_failure_json_retains_error_and_reason(self):
        self.failure_json("bootstrap_hashes")

    def test_remote_opaque_failure_retains_both_streams_without_progress(self):
        self.opaque_failure("remote")

    def test_readonly_opaque_failure_retains_both_streams_without_progress(self):
        self.opaque_failure("read_only")

    def test_bootstrap_opaque_failure_retains_both_streams_without_progress(self):
        self.opaque_failure("bootstrap_hashes")

    def test_remote_opaque_failure_bounds_each_stream_to_last_2000(self):
        self.bounded_failure("remote")

    def test_readonly_opaque_failure_bounds_each_stream_to_last_2000(self):
        self.bounded_failure("read_only")

    def test_bootstrap_opaque_failure_bounds_each_stream_to_last_2000(self):
        self.bounded_failure("bootstrap_hashes")

    def test_remote_zero_exit_uses_normal_helper_response(self):
        self.success("remote")

    def test_readonly_zero_exit_uses_normal_check_response(self):
        self.success("read_only")

    def test_bootstrap_zero_exit_uses_hash_dict_without_ok_field(self):
        self.success("bootstrap_hashes")


class ClixmlDiagnosticsTests(unittest.TestCase):
    """Counterexamples for diagnostic loss; only parse synthetic local text."""

    @staticmethod
    def envelope(body):
        return ('#< CLIXML\n<Objs Version="1.1.0.1" '
                'xmlns="http://schemas.microsoft.com/powershell/2004/04">'
                + body + '</Objs>')

    def test_error_and_warning_objects_prefer_to_string(self):
        text = self.envelope(
            '<Obj S="Error"><ToString>offline object error one_x000D__x000A_'
            'offline object error two</ToString><MS>'
            '<S N="Message">offline secondary property must not duplicate</S>'
            '</MS></Obj>'
            '<Obj S="Warning"><ToString>offline object warning &amp; detail</ToString></Obj>')
        actual = demo.strip_clixml(text).replace("\r\n", "\n")
        self.assertIn("offline object error one\noffline object error two", actual)
        self.assertIn("offline object warning & detail", actual)
        self.assertNotIn("offline secondary property", actual)
        for noise in ("#< CLIXML", "<Objs", "<Obj", "_x000D_", "_x000A_"):
            self.assertNotIn(noise, actual)

    def test_only_progress_is_removed_other_streams_are_retained(self):
        text = self.envelope(
            '<Obj S="progress"><ToString>offline progress must disappear</ToString></Obj>'
            '<S S="Information">offline information remains</S>'
            '<S S="Verbose">offline verbose remains</S>'
            '<S S="Debug">offline debug remains</S>'
            '<Obj><ToString>offline unlabeled diagnostic remains</ToString></Obj>')
        actual = demo.strip_clixml(text)
        for expected in ("offline information remains", "offline verbose remains",
                         "offline debug remains", "offline unlabeled diagnostic remains"):
            self.assertIn(expected, actual)
        self.assertNotIn("offline progress must disappear", actual)

    def test_progress_without_diagnostic_text_is_empty(self):
        text = self.envelope(
            '<Obj S="progress"><MS><PR N="Record"><I32 N="ActivityId">0</I32>'
            '</PR></MS></Obj>')
        self.assertEqual(demo.strip_clixml(text), "")
        with self.assertRaises(demo.DemoError) as caught:
            demo.decode_response("r3", "read_only", 20, "", text)
        message = str(caught.exception)
        self.assertIn("r3 read_only failed: exit=20", message)
        self.assertNotIn("CLIXML", message)
        self.assertNotIn("ActivityId", message)

    def test_malformed_closed_envelope_keeps_diagnostic_and_marks_invalid(self):
        text = '#< CLIXML\n<Objs><S S="Error">offline damaged diagnostic</Objs>'
        actual = demo.strip_clixml(text)
        self.assertIn("invalid CLIXML", actual)
        self.assertIn("offline damaged diagnostic", actual)
        self.assertNotIn("#< CLIXML", actual)
        self.assertNotIn("<Objs", actual)
        self.assertNotIn('<S S="Error">', actual)

    def test_unclosed_envelope_keeps_diagnostic_and_marks_invalid(self):
        text = '#< CLIXML\n<Objs><S S="Error">offline truncated diagnostic'
        actual = demo.strip_clixml(text)
        self.assertIn("invalid CLIXML", actual)
        self.assertIn("offline truncated diagnostic", actual)
        self.assertNotIn("#< CLIXML", actual)
        self.assertNotIn("<Objs", actual)
        self.assertNotIn('<S S="Error">', actual)


class EvidenceParsingTests(unittest.TestCase):
    def timing_events(self):
        return [
            {"type": "provenance_policy", "timestamp": "2026-10-12T00:00:00Z"},
            {"type": "multi_receiver_session", "session_id": "offline-session",
             "timestamp": "2026-10-12T00:00:01Z"},
            {"type": "receiver_lane_final", "session_id": "offline-session",
             "timestamp": "2026-10-12T00:00:03Z", "metrics": {"receiver_id": "r1"}},
            {"type": "receiver_lane_final", "session_id": "offline-session",
             "timestamp": "2026-10-12T00:00:06Z", "metrics": {"receiver_id": "r2"}},
        ]

    def parse_timings(self, events):
        return demo.parse_lane_timings("\n".join(json.dumps(e) for e in events),
                                      "offline-session", ["r1", "r2", "r3"])

    def test_lane_times_use_session_and_each_terminal_event(self):
        self.assertEqual(self.parse_timings(self.timing_events()), {"r1": 2.0, "r2": 5.0, "r3": None})

    def test_timing_start_is_required(self):
        with self.assertRaises(demo.DemoError):
            self.parse_timings(self.timing_events()[2:])

    def test_terminal_event_wrong_session_rejected(self):
        events = self.timing_events()
        events[-1]["session_id"] = "other-session"
        with self.assertRaises(demo.DemoError):
            self.parse_timings(events)

    def test_duplicate_terminal_event_rejected(self):
        events = self.timing_events()
        events.append(events[-1])
        with self.assertRaises(demo.DemoError):
            self.parse_timings(events)

    def test_negative_lane_duration_rejected(self):
        events = self.timing_events()
        events[-1]["timestamp"] = "2026-10-11T23:59:59Z"
        with self.assertRaises(demo.DemoError):
            self.parse_timings(events)

    def test_terminal_times_preserve_each_lane_timestamp_and_missing_lane(self):
        events = self.timing_events()
        events.append({"type": "receiver_lane_failed", "session_id": "offline-session",
                       "timestamp": "2026-10-12T00:00:08Z", "metrics": {"receiver_id": "r3"}})
        text = "\n".join(json.dumps(event) for event in events)
        actual = demo.parse_lane_terminal_times(text, "offline-session", ["r1", "r2", "r3"])
        self.assertEqual(actual, {"r1": "2026-10-12T00:00:03+00:00",
                                  "r2": "2026-10-12T00:00:06+00:00",
                                  "r3": "2026-10-12T00:00:08+00:00"})
        missing = demo.parse_lane_terminal_times("\n".join(json.dumps(event) for event in events[:-1]),
                                                 "offline-session", ["r1", "r2", "r3"])
        self.assertIsNone(missing["r3"])

    def test_terminal_times_keep_strict_session_duplicate_and_duration_checks(self):
        malformed = []
        events = self.timing_events()
        events[-1]["session_id"] = "other-session"
        malformed.append(events)
        events = self.timing_events()
        events.append(events[-1])
        malformed.append(events)
        events = self.timing_events()
        events[-1]["timestamp"] = "2026-10-11T23:59:59Z"
        malformed.append(events)
        events = self.timing_events()
        events[-1]["timestamp"] = "2026-10-12T00:00:03"
        malformed.append(events)
        malformed.append(self.timing_events()[2:])
        for index, events in enumerate(malformed):
            with self.subTest(malformed=index), self.assertRaises(demo.DemoError):
                demo.parse_lane_terminal_times("\n".join(json.dumps(event) for event in events),
                                                "offline-session", ["r1", "r2", "r3"])

    def test_lane_event_nontext_timestamps_are_explicitly_rejected(self):
        for timestamp in (None, []):
            for parser in (demo.parse_lane_timings, demo.parse_lane_terminal_times):
                with self.subTest(timestamp=timestamp, parser=parser.__name__):
                    events = self.timing_events()
                    events[-1]["timestamp"] = timestamp
                    with self.assertRaises(demo.DemoError):
                        parser("\n".join(json.dumps(event) for event in events),
                               "offline-session", ["r1", "r2", "r3"])

    def test_agent_cache_is_cumulative_not_summed_per_lane(self):
        logs = {"a1": "agent=a1 receiver_id=r1 chunk_cache hits=1 misses=3 cached_bytes=4096\n"
                      "agent=a1 receiver_id=r2 chunk_cache hits=4 misses=4 cached_bytes=8192\n",
                "a2": "agent=a2 receiver_id=r1 chunk_cache hits=2 misses=8 cached_bytes=16384\n"}
        metrics = demo.cache_metrics(logs, ["r1", "r2", "r3"])
        self.assertEqual(metrics["total_hits"], 6)
        self.assertEqual(metrics["total_misses"], 12)
        self.assertEqual(metrics["agents"]["a1"]["hits"], 4)
        self.assertEqual(metrics["lanes"]["r1"]["a1"]["hits"], 1)
        self.assertEqual(metrics["lanes"]["r2"]["a1"]["hits"], 4)
        self.assertIn("snapshot", metrics["scope"])

    def test_absent_cache_metrics_are_not_fabricated_zero(self):
        metrics = demo.cache_metrics({"a1": "no cache receipt\n"}, ["r1", "r2", "r3"])
        self.assertIsNone(metrics["total_hits"])
        self.assertIsNone(metrics["total_misses"])

    def test_lane_summary_statuses(self):
        text = ("LANE_SUMMARY receiver=r1 status=verified reason= total=2 completed=2 rejected=0 failed=0 stale=0 timeouts=0 requeues=0 blake3=abcd\n"
                "LANE_SUMMARY receiver=r2 status=failed reason=receiver_unavailable total=2 completed=0 rejected=0 failed=2 stale=0 timeouts=1 requeues=0 blake3=\n")
        summaries = demo.parse_lane_summaries(text, ["r1", "r2", "r3"])
        self.assertEqual(summaries["r1"]["status"], "verified")
        self.assertEqual(summaries["r2"]["status"], "failed")
        self.assertNotIn("r3", summaries)


class FaultReceiptTests(unittest.TestCase):
    """Use synthetic timestamps and counts only; never contact a Receiver."""

    def record(self, **changes):
        record = {"requested": True, "target_receiver": "r3",
                  "snapshot_utc": "2026-10-17T10:00:01+00:00", "completed_chunks": 4,
                  "stop_issued_utc": "2026-10-17T10:00:02+00:00",
                  "stop_completed_utc": "2026-10-17T10:00:03+00:00", "stop_state": "stopped"}
        record.update(changes)
        return record

    @staticmethod
    def terminals(target="2026-10-17T10:00:05+00:00"):
        return {"r1": "2026-10-17T10:00:04+00:00", "r2": "2026-10-17T10:00:06+00:00", "r3": target}

    def test_stop_before_target_lane_end_is_effective_and_preserves_snapshot(self):
        record = self.record()
        actual = demo.finalize_fault_record(record, self.terminals())
        self.assertIs(actual["fault_effective"], True)
        self.assertEqual(actual["effectiveness_reason"], "receiver_stopped_before_lane_ended")
        for field in record:
            self.assertEqual(actual[field], record[field])
        self.assertNotIn("fault_effective", record, "receipt finalization must not mutate caller data")

    def test_target_already_ended_before_or_at_stop_completion_is_not_effective(self):
        for target in ("2026-10-17T10:00:01+00:00", "2026-10-17T10:00:03+00:00"):
            with self.subTest(target_end=target):
                actual = demo.finalize_fault_record(self.record(), self.terminals(target))
                self.assertIs(actual["fault_effective"], False)
                self.assertEqual(actual["effectiveness_reason"], "lane_ended_before_stop_completed")

    def test_unrequested_or_uncompleted_stop_is_not_effective(self):
        for record, reason in ((self.record(requested=False), "not_requested"),
                               (self.record(stop_completed_utc=None, stop_state="error"), "stop_not_completed"),
                               (self.record(stop_state="already_absent"), "receiver_was_not_running")):
            with self.subTest(reason=reason):
                actual = demo.finalize_fault_record(record, self.terminals())
                self.assertIs(actual["fault_effective"], False)
                self.assertEqual(actual["effectiveness_reason"], reason)

    def test_missing_target_terminal_evidence_does_not_claim_effective_fault(self):
        actual = demo.finalize_fault_record(self.record(), self.terminals(None))
        self.assertIsNone(actual["fault_effective"])
        self.assertEqual(actual["effectiveness_reason"], "missing_terminal_event")

    def test_invalid_or_reversed_stop_timestamps_are_rejected(self):
        for changes in ({"stop_completed_utc": "2026-10-17T10:00:01+00:00"},
                        {"stop_issued_utc": "2026-10-17T10:00:02"},
                        {"stop_completed_utc": "2026-10-17T10:00:03"},
                        {"stop_completed_utc": "not-a-time"}):
            with self.subTest(changes=changes), self.assertRaises((demo.DemoError, ValueError)):
                demo.finalize_fault_record(self.record(**changes), self.terminals())

    def test_fault_comparison_uses_offsets_instead_of_lexical_order(self):
        actual = demo.finalize_fault_record(self.record(), self.terminals("2026-10-17T11:00:01+01:00"))
        self.assertIs(actual["fault_effective"], False)
        self.assertEqual(actual["effectiveness_reason"], "lane_ended_before_stop_completed")


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.tool = demo.Demo.__new__(demo.Demo)
        self.tool.work = Path(self.temp.name)
        self.tool.hosts = demo.validate_hosts(host_document())
        self.tool.dc = self.tool.hosts[0]
        self.tool.dist = self.tool.work / "dist"
        self.tool.config = {"offline": True}
        self.tool.remote = mock.Mock(side_effect=AssertionError("unexpected offline remote request"))

    def test_verify_accepts_helper_list_response(self):
        self.tool.remote.return_value = {"ok": True, "files": [{"name": "receiver", "sha256": "a" * 64}]}
        self.tool.remote.side_effect = None
        self.tool.verify_files(self.tool.hosts[1], {"receiver": "a" * 64})
        request = self.tool.remote.call_args.args[1]
        self.assertEqual(request["op"], "verify")
        self.assertEqual(request["files"], [{"name": "receiver", "sha256": "a" * 64}])

    def test_verify_mismatch_is_not_marked_success(self):
        self.tool.remote.return_value = {"ok": True, "files": [{"name": "receiver", "sha256": "b" * 64}]}
        self.tool.remote.side_effect = None
        with self.assertRaises(demo.DemoError):
            self.tool.verify_files(self.tool.hosts[1], {"receiver": "a" * 64})

    def test_helper_duplicate_missing_extra_rows_rejected(self):
        for rows in ([], [{"name": "receiver"}, {"name": "receiver"}],
                     [{"name": "receiver"}, {"name": "other"}]):
            with self.subTest(rows=rows), self.assertRaises(demo.DemoError):
                demo.files_by_name(rows, ["receiver"])

    def test_require_push_bootstraps_before_helper_execution(self):
        timeline = []
        entries = {h.id: {"receiver": "a" * 64} for h in self.tool.hosts}
        self.tool.read_only = mock.Mock(side_effect=lambda h: timeline.append((h.id, "readonly")))
        self.tool.bootstrap_hashes = mock.Mock(side_effect=lambda h, e: timeline.append((h.id, "bootstrap")))
        self.tool.verify_files = mock.Mock(side_effect=lambda h, e: timeline.append((h.id, "helper")))
        with mock.patch.object(demo, "read_json", return_value={"verified": True, "hosts": entries}):
            self.tool.require_push()
        self.assertEqual(timeline, [(h.id, stage) for h in self.tool.hosts
                                    for stage in ("readonly", "bootstrap", "helper")])

    def test_bootstrap_mismatch_stops_before_uploaded_helper(self):
        self.tool.read_only = mock.Mock()
        self.tool.bootstrap_hashes = mock.Mock(side_effect=demo.DemoError("SHA-256 mismatch"))
        self.tool.verify_files = mock.Mock()
        entries = {h.id: {"receiver": "a" * 64} for h in self.tool.hosts}
        with mock.patch.object(demo, "read_json", return_value={"verified": True, "hosts": entries}):
            with self.assertRaises(demo.DemoError):
                self.tool.require_push()
        self.tool.verify_files.assert_not_called()
        self.tool.remote.assert_not_called()

    def test_bootstrap_remote_uses_trusted_inline_hash_command(self):
        self.tool.transport = mock.Mock()
        self.tool.transport.ssh_argv.side_effect = lambda h, command: ["ssh", command]
        self.tool.transport.execute_result.return_value = (0, json.dumps({"remote_linux.py": "a" * 64}), "")
        self.tool.bootstrap_hashes(self.tool.hosts[1], {"remote_linux.py": "a" * 64})
        argv, payload = self.tool.transport.execute_result.call_args.args
        self.assertIn("python3 -E -c ", argv[-1])
        self.assertIn("sha256sum", argv[-1])
        self.assertNotIn("remote_linux.py", argv[-1])
        self.assertEqual(json.loads(payload)["names"], ["remote_linux.py"])
        self.tool.remote.assert_not_called()

    def test_collect_normalizes_list_and_fetches_only_evidence(self):
        names = ["receiver.stdout.log", "receiver.stderr.log", "output.bin.ledger.json"]
        content = {name: ("offline-" + name).encode() for name in names}
        rows = [{"name": name, "exists": True,
                 "sha256": hashlib.sha256(content[name]).hexdigest(), "bytes": len(content[name])} for name in names]

        def response(host, request):
            if request["op"] == "status":
                return {"ok": True, "alive": False}
            self.assertEqual(request, {"op": "collect", "names": names})
            return {"ok": True, "files": rows}

        def fetch(host, name, destination):
            self.assertIn(name, names)
            Path(destination).write_bytes(content[name])

        self.tool.remote.side_effect = response
        self.tool.fetch = mock.Mock(side_effect=fetch)
        with mock.patch.object(demo, "write_json") as receipt_writer, mock.patch("builtins.print"):
            self.tool.collect()
        self.assertEqual(self.tool.fetch.call_count, 9)
        receipt = receipt_writer.call_args.args[1]
        self.assertEqual(receipt["errors"], [])
        self.assertEqual(set(receipt["hosts"]), {"r1", "r2", "r3"})
        self.assertNotIn("output.bin", {call.args[1] for call in self.tool.fetch.call_args_list})
        self.assertFalse(any("private" in call.args[1] for call in self.tool.fetch.call_args_list))

    def test_stop_requests_only_fixed_owned_pid_roles(self):
        self.tool.remote.side_effect = lambda host, request: {"ok": True, "stopped": True}
        (self.tool.work / "push-receipt.json").write_text("{}")
        with mock.patch("builtins.print"), mock.patch.object(self.tool, "dashboard_stop", return_value={"state": "not_started"}) as panel:
            self.tool.stop()
        panel.assert_called_once_with()
        requests = [(call.args[0].id, call.args[1]) for call in self.tool.remote.call_args_list]
        self.assertEqual(len(requests), 10)
        self.assertEqual([r["role"] for hid, r in requests if hid == "r1"][:7],
                         ["coordinator", "agent-a4", "agent-a3", "agent-a2", "agent-a1", "nats", "sender"])
        self.assertTrue(all(set(request) == {"op", "role"} and request["op"] == "stop"
                            for hid, request in requests))

    def run_fault_offline(self, target_end="2026-10-17T10:00:05+00:00", stop_error=False,
                         stop_state="stopped", status_document=None):
        """Run the real Python orchestration path with every external interaction mocked."""
        nats = self.tool.work / "nats-server"
        nats.write_bytes(b"offline-marker-not-an-executable")
        self.tool.require_push = mock.Mock()
        self.tool.prepared = mock.Mock(return_value={"session_id": "offline-session", "sender_port": 29000})
        self.tool.health = mock.Mock(return_value=True)
        self.tool.local_logs = mock.Mock(return_value="LANE_SUMMARY receiver=r3 status=failed reason=offline\n")
        self.tool.args = SimpleNamespace(kill_receiver="r3", after_chunks=4,
                                         nats_server=str(nats), nats_port=24222,
                                         timeout=600, malicious_agent=False)
        process = SimpleNamespace(poll=mock.Mock(side_effect=[None, 0]), wait=mock.Mock(return_value=0))
        self.tool.local = SimpleNamespace(CHILDREN={"coordinator": process})
        timeline = []

        def utc_value():
            value = "2026-10-17T10:00:" + str(sum(row[0] == "utc" for row in timeline)).zfill(2) + "+00:00"
            timeline.append(("utc", value))
            return value

        def remote(host, request):
            if request == {"op": "stop", "role": "receiver"}:
                self.assertEqual(host.id, "r3")
                timeline.append(("receiver-stop", host.id))
                if stop_error:
                    raise demo.DemoError("offline stop failed")
                return {"ok": True, "state": stop_state}
            if request["op"] == "status":
                return {"ok": True, "alive": True}
            self.assertEqual(request["op"], "start")
            return {"ok": True}

        self.tool.remote.side_effect = remote
        events = [{"type": "multi_receiver_session", "session_id": "offline-session",
                   "timestamp": "2026-10-17T10:00:00+00:00"}]
        events += [{"type": "receiver_lane_final", "session_id": "offline-session",
                    "timestamp": stamp, "metrics": {"receiver_id": rid}}
                   for rid, stamp in FaultReceiptTests.terminals(target_end).items()]
        (self.tool.work / "events.jsonl").write_text("\n".join(json.dumps(row) for row in events), encoding="utf-8")
        original_read_text = Path.read_text

        def read_text(path, *args, **kwargs):
            if str(path).replace("\\", "/") in ("/proc/net/tcp", "/proc/net/tcp6"):
                return "offline proc socket table header\n"
            return original_read_text(path, *args, **kwargs)

        sock = mock.MagicMock()
        sock.__enter__.return_value = sock
        sock.makefile.return_value.readline.return_value = b'INFO {"jetstream":true}\r\n'
        opener = mock.Mock()
        status = ({"session_id": "offline-session", "completed_chunks": 4}
                  if status_document is None else status_document)
        opener.open.return_value = io.StringIO(json.dumps(status))
        with mock.patch.object(demo, "read_json", return_value={"total_chunks": 128}), \
                mock.patch.object(demo.Path, "read_text", new=read_text), \
                mock.patch.object(demo.socket, "create_connection", return_value=sock) as socket_mock, \
                mock.patch.object(demo.urllib.request, "build_opener", return_value=opener), \
                mock.patch.object(demo.time, "sleep"), \
                mock.patch.object(demo.time, "monotonic", return_value=0), \
                mock.patch.object(demo, "utc", side_effect=utc_value), \
                mock.patch.object(demo, "write_json") as writer, mock.patch("builtins.print"):
            error = None
            try:
                result = self.tool.run()
            except demo.DemoError as exc:
                result, error = None, exc
            socket_mock.assert_called_once_with(("127.0.0.1", 24222), timeout=2)
            writer.assert_called_once()
            self.assertEqual(writer.call_args.args[0], self.tool.work / "run-receipt.json")
            receipt = writer.call_args.args[1]
        return result, error, receipt, timeline

    def test_run_records_actual_stop_order_chunk_snapshot_and_all_lane_ends(self):
        result, error, receipt, timeline = self.run_fault_offline()
        self.assertEqual(result, 0)
        self.assertIsNone(error)
        fault = receipt["fault"]
        self.assertEqual(fault["snapshot_utc"], "2026-10-17T10:00:01+00:00")
        self.assertEqual(fault["completed_chunks"], 4)
        self.assertEqual(fault["stop_issued_utc"], "2026-10-17T10:00:02+00:00")
        self.assertEqual(fault["stop_completed_utc"], "2026-10-17T10:00:03+00:00")
        position = timeline.index(("receiver-stop", "r3"))
        self.assertEqual(timeline[position - 1], ("utc", fault["stop_issued_utc"]))
        self.assertEqual(timeline[position + 1], ("utc", fault["stop_completed_utc"]))
        self.assertIs(receipt["fault_effective"], True)
        self.assertEqual(receipt["scenario"], "fault_isolation")
        self.assertEqual(receipt["lane_ended_utc"], FaultReceiptTests.terminals())
        self.assertEqual(receipt["timing_evidence_errors"], [])
        starts = [call.args[1] for call in self.tool.remote.call_args_list if call.args[1]["op"] == "start"]
        self.assertEqual([row["role"] for row in starts],
                         ["nats", *("agent-" + aid for aid in demo.AGENT_IDS), "coordinator"])

    def test_run_writes_receipt_and_rejects_fault_if_target_finished_before_stop(self):
        result, error, receipt, _ = self.run_fault_offline("2026-10-17T10:00:02+00:00")
        self.assertIsNone(result)
        self.assertIsInstance(error, demo.DemoError)
        self.assertIs(receipt["fault_effective"], False)
        self.assertTrue(receipt["fault_triggered"])
        self.assertEqual(receipt["scenario"], "fault_not_effective")
        self.assertEqual(receipt["fault"]["effectiveness_reason"], "lane_ended_before_stop_completed")

    def test_run_keeps_stop_failure_evidence_without_claiming_effective_fault(self):
        _, error, receipt, _ = self.run_fault_offline(stop_error=True)
        self.assertIsInstance(error, demo.DemoError)
        self.assertIs(receipt["fault_effective"], False)
        self.assertIsNone(receipt["fault"]["stop_completed_utc"])
        self.assertEqual(receipt["fault"]["effectiveness_reason"], "stop_not_completed")
        self.assertEqual(receipt["fault_probe_errors"][0]["error"], "offline stop failed")

    def test_run_already_exited_receiver_does_not_count_as_triggered_fault(self):
        _, error, receipt, _ = self.run_fault_offline(stop_state="already_exited")
        self.assertIsInstance(error, demo.DemoError)
        self.assertIs(receipt["fault_triggered"], False)
        self.assertIs(receipt["fault_effective"], False)
        self.assertIsNotNone(receipt["fault"]["stop_issued_utc"])
        self.assertIsNotNone(receipt["fault"]["stop_completed_utc"])
        self.assertEqual(receipt["fault"]["effectiveness_reason"], "receiver_was_not_running")

    def test_run_nonobject_status_keeps_probe_error_and_writes_ineffective_receipt(self):
        _, error, receipt, _ = self.run_fault_offline(status_document=[{"completed_chunks": 4}])
        self.assertIsInstance(error, demo.DemoError)
        self.assertIs(receipt["fault_triggered"], False)
        self.assertIs(receipt["fault_effective"], False)
        self.assertEqual(receipt["scenario"], "fault_not_effective")
        self.assertIsNone(receipt["fault"]["stop_issued_utc"])
        self.assertEqual(receipt["fault"]["effectiveness_reason"], "stop_not_completed")
        self.assertEqual(len(receipt["fault_probe_errors"]), 1)
        self.assertIn("object", receipt["fault_probe_errors"][0]["error"])
        self.assertFalse(any(call.args[1] == {"op": "stop", "role": "receiver"}
                             for call in self.tool.remote.call_args_list))


class Fix4SourceScopeTests(unittest.TestCase):
    def scope(self, rows, digest_match=True):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "cmd/agent/main.go"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"offline source marker")
            digest = hashlib.sha256(source.read_bytes()).hexdigest() if digest_match else "0" * 64
            with mock.patch.object(check_static, "GO_FIX4_PINS", {"cmd/agent/main.go": digest}), \
                    mock.patch.object(check_static, "GO_FIX4_NEW", []):
                return check_static.allowed_source_changes(rows, root)

    def test_only_authorized_source_with_exact_pin_is_allowed(self):
        self.assertTrue(self.scope([["M", "cmd/agent/main.go"]]))

    def test_unapproved_original_go_path_is_rejected(self):
        self.assertFalse(self.scope([["M", "internal/qos/quality.go"]]))

    def test_authorized_source_with_different_bytes_is_rejected(self):
        self.assertFalse(self.scope([["M", "cmd/agent/main.go"]], digest_match=False))


if __name__ == "__main__":
    unittest.main(verbosity=2)
