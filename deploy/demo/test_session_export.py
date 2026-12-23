"""Offline public ZIP policy, with synthetic files only and no deployment calls."""
import gzip
import contextlib
import io
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock
import zipfile

import session_export as export

SCENARIO = "20261020T100000Z-1234abcd"
SESSION = "public-offline-session"


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="session-export-offline-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.scene = self.base / "scenario-runs" / SCENARIO
        self.scene.mkdir(parents=True)
        self.records = self.base / "scenario-records"
        self.records.mkdir()
        self.out = self.base / "public.zip"
        event = {"timestamp": "2026-10-20T10:00:00Z", "type": "multi_receiver_session", "session_id": SESSION,
                 "metrics": {"receivers": ["r1", "r2", "r3"]}, "event_hash": "a" * 64, "audit_mac": "b" * 64}
        self.event_bytes = json.dumps(event).encode() + b"\n"
        (self.scene / "events.jsonl").write_bytes(self.event_bytes)
        (self.scene / "manifest.json").write_text(json.dumps({"session_id": SESSION, "total_chunks": 128,
            "final_file_hash": "c" * 64, "chunks": [{"chunk_index": 0, "nonce": "public-nonce"}],
            "key_envelopes": [{"ciphertext": "public-wrapped-recipient-data", "sender_key_id": "public-sender"}]}))
        self.checkpoint = json.dumps({"version": 5, "session_id": SESSION, "checkpoint_mac": "d" * 64,
             "state": {"Chunks": {"0": {"State": "completed"}}, "Agents": {}, "FinalFileVerified": False}}).encode()
        (self.scene / "coordinator-checkpoint.json.r1").write_bytes(self.checkpoint)
        (self.records / (SCENARIO + ".hosts.json")).write_text(json.dumps({"hosts": [{"id": rid, "os": "windows" if rid == "r3" else "linux", "ssh_host": "192.0.2.1"} for rid in ("r1", "r2", "r3")]}))
        (self.records / (SCENARIO + ".receipt.json")).write_text(json.dumps({"scenario": "kill-r3", "fault_effective": True, "source": "/public/test/source.bin"}))
        (self.scene / "run-receipt.json").write_text(json.dumps({"fault_effective": True, "fault": {
            "target_receiver": "r3", "stop_issued_utc": "2026-10-20T10:00:01Z", "stop_completed_utc": "2026-10-20T10:00:02Z"}}))

    def create(self):
        return export.export_session(self.base, SCENARIO, self.out)

    def test_public_zip_inventory_hashes_and_original_evidence_bytes(self):
        original = {path: path.read_bytes() for path in self.scene.iterdir()}
        result = self.create()
        self.assertEqual(result["sha256"], export.digest(self.out.read_bytes()))
        with zipfile.ZipFile(self.out) as archive:
            names = archive.namelist()
            self.assertEqual(len(names), len(set(names)))
            inventory = json.loads(archive.read("session-export.json"))
            self.assertEqual(inventory["schema"], export.SCHEMA)
            self.assertEqual(inventory["scenario_id"], SCENARIO)
            self.assertTrue(inventory["exported_utc"].endswith("Z"))
            rows = dict(line.split("  ", 1)[::-1] for line in archive.read("SHA256SUMS").decode().splitlines())
            self.assertEqual(set(rows), set(names) - {"SHA256SUMS"})
            for name, sha in rows.items():
                self.assertEqual(export.digest(archive.read(name)), sha)
            for row in inventory["files"]:
                self.assertEqual(len(archive.read(row["path"])), row["bytes"])
                self.assertEqual(export.digest(archive.read(row["path"])), row["sha256"])
            prefix = "scenario-runs/" + SCENARIO + "/"
            self.assertEqual(archive.read(prefix + "events.jsonl"), self.event_bytes)
            self.assertEqual(archive.read(prefix + "coordinator-checkpoint.json.r1"), self.checkpoint)
            manifest = json.loads(archive.read(prefix + "manifest.public.json"))
            self.assertNotIn("key_envelopes", manifest)
            self.assertNotIn("chunks", manifest)
            receipt = json.loads(archive.read("scenario-records/" + SCENARIO + ".receipt.json"))
            self.assertEqual(receipt["fault"]["target_receiver"], "r3")
            self.assertNotIn("source", receipt)
            hosts = json.loads(archive.read("scenario-records/" + SCENARIO + ".hosts.json"))
            self.assertTrue(all(set(row) == {"id", "os"} for row in hosts["hosts"]))
            self.assertTrue(all(stat.S_ISREG(info.external_attr >> 16) for info in archive.infolist()))
        self.assertEqual(original, {path: path.read_bytes() for path in self.scene.iterdir()})

    def test_runtime_private_siblings_are_excluded_without_opening_them(self):
        forbidden = {"transfer-secret.txt", "session-control-token.txt", "r1.private.json", "source.bin", "output.bin"}
        for name in forbidden:
            (self.scene / name).write_bytes(b"synthetic-private-sibling-never-read")
        original_open = Path.open
        def checked_open(path, *args, **kwargs):
            self.assertNotIn(path.name, forbidden)
            return original_open(path, *args, **kwargs)
        with mock.patch.object(Path, "open", autospec=True, side_effect=checked_open):
            self.create()
        with zipfile.ZipFile(self.out) as archive:
            self.assertFalse(any(Path(name).name in forbidden for name in archive.namelist()))

    def test_private_candidates_and_unsafe_archive_paths_are_rejected(self):
        prefix = "scenario-runs/" + SCENARIO + "/"
        for name in (prefix + "transfer-secret.txt", prefix + "r3.private.json", prefix + "session-control-token.txt",
                     prefix + "source.bin", prefix + "output.bin", "../events.jsonl", "/events.jsonl", "C:\\events.jsonl",
                     prefix + "../events.jsonl", prefix + "EVENTS.JSONL"):
            with self.subTest(name=name), self.assertRaises(export.ExportError):
                export.public_name(name, SCENARIO)

    def test_private_payload_in_whitelisted_artifact_stops_before_output(self):
        for key in ("private_key", "transfer_secret", "auth_token", "AuthKey", "password"):
            event = json.loads(self.event_bytes)
            event["metrics"][key] = "synthetic-private-marker"
            (self.scene / "events.jsonl").write_text(json.dumps(event) + "\n")
            with self.subTest(key=key), self.assertRaises(export.ExportError):
                self.create()
            self.assertFalse(self.out.exists())

    def test_duplicate_schema_fields_and_partial_events_are_rejected(self):
        for data in (b'{"timestamp":"x","type":"x","type":"y"}\n', self.event_bytes.rstrip(b"\n"),
                     b'{"timestamp":"x","type":"x","private_key":"synthetic"}\n'):
            (self.scene / "events.jsonl").write_bytes(data)
            with self.assertRaises(export.ExportError):
                self.create()

    def test_existing_output_and_late_collision_are_not_overwritten(self):
        self.out.write_bytes(b"keep-existing-public-archive")
        with self.assertRaises(export.ExportError):
            self.create()
        self.assertEqual(self.out.read_bytes(), b"keep-existing-public-archive")
        self.out.unlink()
        publish = export.publish_no_replace
        def collide(source, destination):
            Path(destination).write_bytes(b"concurrent-public-file")
            return publish(source, destination)
        with mock.patch.object(export, "publish_no_replace", side_effect=collide), self.assertRaises(FileExistsError):
            self.create()
        self.assertEqual(self.out.read_bytes(), b"concurrent-public-file")
        self.assertFalse(list(self.base.glob(".public-session-*")))

    def test_byte_caps_and_linked_inputs_are_refused(self):
        with mock.patch.object(export, "MAX_EVENTS", 10), self.assertRaises(export.ExportError):
            self.create()
        with mock.patch.object(export.Path, "lstat", return_value=mock.Mock(st_mode=stat.S_IFLNK)), self.assertRaises(export.ExportError):
            self.create()

    def test_actual_malicious_fixture_event_schema_is_accepted_without_keys(self):
        fixture = Path(__file__).resolve().parents[2] / "internal/transferctl/testdata/session/malicious.events.jsonl.gz"
        events = gzip.decompress(fixture.read_bytes())
        self.assertIsInstance(export.validate_events(events), str)

    def test_coordinator_public_keyring_digest_event_shapes_are_preserved(self):
        # Exact public argument shapes from applyAgentKeyringReload in
        # cmd/coordinator/main.go; values below are synthetic public test data.
        common = {"timestamp": "2026-10-20T10:00:01Z", "session_id": SESSION}
        events = [
            dict(common, type="agent_revocation_enforced", agent_id="a4", status="revoked",
                 reason="trusted_keyring_live_reload", metrics={"released_assignments": 2,
                 "generation": 7, "keyring_digest": "a" * 64}),
            dict(common, type="trusted_keyring_reload", status="accepted", reason="atomic_snapshot_replaced",
                 metrics={"kind": "agent-ed25519", "generation": 7, "keyring_digest": "a" * 64,
                          "candidate_file_digest": "b" * 64, "revoked_agents": ["a4"]}),
        ]
        raw = self.event_bytes + b"".join(json.dumps(event).encode() + b"\n" for event in events)
        (self.scene / "events.jsonl").write_bytes(raw)
        self.assertEqual(export.validate_events(raw), SESSION)
        self.create()
        with zipfile.ZipFile(self.out) as archive:
            self.assertEqual(archive.read("scenario-runs/" + SCENARIO + "/events.jsonl"), raw)

    def test_public_keyring_digest_requires_exact_lowercase_sha256_string(self):
        for key in ("keyring_digest", "KeyRing-Digest", "keyringdigest"):
            export.reject_private({"metrics": {key: "0123456789abcdef" * 4}})
        for value in (None, True, 123, [], {}, "", "a" * 63, "a" * 65, "A" * 64, "g" * 64,
                      "a" * 64 + "\n"):
            event = json.loads(self.event_bytes)
            event["metrics"]["keyring_digest"] = value
            (self.scene / "events.jsonl").write_text(json.dumps(event) + "\n")
            with self.subTest(value=value), self.assertRaises(export.ExportError):
                self.create()
            self.assertFalse(self.out.exists())

    def test_other_keyring_and_private_fields_remain_forbidden(self):
        for key in ("keyring", "public_keyring", "keyring_digest_extra", "private_keyring_digest", "private_key"):
            with self.subTest(key=key), self.assertRaises(export.ExportError):
                export.reject_private({"metrics": {key: "a" * 64}})

    def test_cli_export_is_local_only_and_never_initializes_transport(self):
        import demo
        args = ["--hosts", "public-hosts.json", "--known-hosts", "not-opened", "--identity-public", "not-opened.pub",
                "--dist", "not-opened", "export-session", SCENARIO, "--out", str(self.out)]
        host = mock.Mock(workdir=str(self.base))
        with mock.patch.object(demo.sys, "platform", "linux"), mock.patch.object(demo.os, "umask"), \
                mock.patch.object(demo, "load_hosts", return_value=[host]), mock.patch.object(demo, "private_dir", side_effect=Path), \
                mock.patch.object(demo, "Demo", side_effect=AssertionError("no deployment instance")) as tool, \
                mock.patch.object(demo, "SSHTransport", side_effect=AssertionError("no SSH transport")) as transport, \
                mock.patch.object(export, "export_session", return_value={"sha256": "public-test-hash"}) as action, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(demo.main(args), 0)
        action.assert_called_once_with(self.base, SCENARIO, self.out)
        tool.assert_not_called()
        transport.assert_not_called()


if __name__ == "__main__":
    unittest.main()
