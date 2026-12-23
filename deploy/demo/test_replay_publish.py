"""Public replay preparation tests; no networking, real identities or keys."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import replay_publish as publish
import replay_site


SCENARIO = "20261021T010203Z-12345678"


class PublicReplayPublishTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="public-replay-unit-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.work = self.root / "private-demo"
        self.work.mkdir(mode=0o700)
        self.source = self.work / "scenario-runs" / SCENARIO
        self.source.mkdir(parents=True, mode=0o700)
        for name, data in (("events.jsonl", b"{}\n"), ("manifest.public.json", b"{}\n"),
                           ("transfer-secret.txt", b"unit-test-authentication-value\n")):
            path = self.source / name
            path.write_bytes(data)
            if os.name != "nt":
                path.chmod(0o600)
        self.site = self.root / "site"
        self.binary = self.root / "dist" / "windows" / "transferctl.exe"
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b"unit-test-binary-only-not-executable")
        self.manifest = self.binary.parent.parent / "SHA256SUMS"
        rows = {}
        for target in ("linux", "windows"):
            for role in publish.APPS:
                name = target + "/" + role + (".exe" if target == "windows" else "")
                rows[name] = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        rows["build-info.txt"] = "1" * 64
        self.rows = rows
        self.manifest.write_text("".join(value + "  " + name + "\n" for name, value in rows.items()), encoding="ascii")
        self.calls = []

    def fake_export(self, argv, **options):
        self.calls.append((argv, options))
        executable = Path(argv[0])
        self.assertNotEqual(executable, self.binary)
        self.assertEqual(executable.name, self.binary.name)
        self.assertTrue(executable.parent.name.startswith(".publish-replay-"))
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(executable.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(executable.parent.stat().st_mode), 0o700)
        output = Path(argv[argv.index("-out") + 1])
        output.mkdir(mode=0o700)
        snapshot = {"started_at": "2026-10-21T01:02:03Z", "verified": 2,
                    "lanes": [{"id": "r1", "os": "linux", "state": "verified"},
                              {"id": "r2", "os": "linux", "state": "verified"},
                              {"id": "r3", "os": "windows", "state": "failed", "reason": "receiver_unreachable"}],
                    "diagnostics": []}
        for name, data in (("snapshot.json", json.dumps(snapshot).encode()),
                           ("events.jsonl", b'{"sequence":1}\n'),
                           ("export-attestation.json", b'{"schema":"unit-fixture"}')):
            (output / name).write_bytes(data)
        return subprocess.CompletedProcess(argv, 0, b'{"ok":true,"original_chain":"verified","original_mac":"verified_at_export"}', b"")

    def fake_build(self, repo, data_source, output):
        require = unittest.TestCase().assertTrue
        catalog = json.loads((data_source / "index.json").read_bytes())
        require(catalog["schema"] == publish.SCHEMA)
        require({item.name for item in (data_source / SCENARIO).iterdir()} == publish.FILES)
        if output.exists():
            raise AssertionError("test fake_build only accepts fresh outputs")
        output.mkdir()
        shutil.copytree(data_source, output / "data")
        return {"schema": "capstone-publication-scan-v1", "exit_code": 0, "all_files_scanned": True, "findings": [], "files": {}, "output": str(output)}

    def run_publish(self, **values):
        return publish.publish_replay(self.work, SCENARIO, self.site, transferctl=self.binary, **values)

    def test_digest_checked_dist_binary(self):
        self.assertEqual(publish.validated_binary(self.binary), self.binary)

    def test_digest_mismatch_rejects_before_process(self):
        self.binary.write_bytes(b"changed-binary")
        with mock.patch.object(publish.subprocess, "run") as run:
            with self.assertRaisesRegex(publish.PublishError, "digest mismatch"):
                self.run_publish()
            run.assert_not_called()
        self.assertFalse(self.site.exists())

    def test_duplicate_or_extra_manifest_member_rejected(self):
        with self.manifest.open("a", encoding="ascii") as stream:
            stream.write(self.rows["build-info.txt"] + "  build-info.txt\n")
        with self.assertRaisesRegex(publish.PublishError, "membership mismatch"):
            publish.validated_binary(self.binary)

    def test_success_stages_and_uses_file_arguments_only(self):
        with mock.patch.object(publish.subprocess, "run", side_effect=self.fake_export), mock.patch.object(replay_site, "build_site", side_effect=self.fake_build):
            result = self.run_publish(title="Fault isolation", description="Receiver failure recording.")
        self.assertTrue(result["ok"])
        self.assertFalse(result["deployed"])
        self.assertEqual(result["entry"]["verified"], 2)
        self.assertEqual(result["entry"]["result"], "receiver_unreachable")
        self.assertEqual(result["scan"]["exit_code"], 0)
        receipt = json.loads((self.work / result["scan_receipt"]).read_bytes())
        self.assertTrue(receipt["all_files_scanned"])
        self.assertNotIn("output", receipt)
        self.assertNotIn(str(self.site), json.dumps(receipt))
        argv, options = self.calls[0]
        self.assertNotIn("unit-test-authentication-value", " ".join(argv))
        self.assertEqual(argv[argv.index("-secret-file") + 1], str(self.source / "transfer-secret.txt"))
        self.assertNotEqual(argv[0], str(self.binary))
        self.assertFalse(any(item in argv for item in ("ssh", "scp", "curl")))
        self.assertEqual(options["stdin"], subprocess.DEVNULL)
        self.assertFalse((self.work / ".publish-replay.lock").exists())
        self.assertFalse(list(self.root.glob(".publish-replay-*")))

    def test_staged_copy_uses_validated_bytes_even_if_dist_changes(self):
        original = self.binary.read_bytes()
        stage = publish._stage_binary

        def change_source(binary, data, temporary):
            self.assertEqual(data, original)
            binary.write_bytes(b"replacement-after-digest-check")
            result = stage(binary, data, temporary)
            self.assertEqual(result.read_bytes(), original)
            return result

        with mock.patch.object(publish, "_stage_binary", side_effect=change_source), \
             mock.patch.object(publish.subprocess, "run", side_effect=self.fake_export), \
             mock.patch.object(replay_site, "build_site", side_effect=self.fake_build):
            self.assertTrue(self.run_publish()["ok"])
        self.assertFalse(list(self.root.glob(".publish-replay-*")))

    def test_staging_failure_does_not_echo_private_path(self):
        temporary = self.root / ".publish-replay-test"
        temporary.mkdir(mode=0o700)
        with mock.patch.object(publish.os, "open", side_effect=PermissionError(13, "denied", str(temporary))):
            with self.assertRaisesRegex(publish.PublishError, "^public export executable staging failed$") as caught:
                publish._stage_binary(self.binary, self.binary.read_bytes(), temporary)
        self.assertNotIn(str(temporary), str(caught.exception))

    @unittest.skipIf(os.name == "nt", "POSIX executable permission bits require the Linux local test runner")
    def test_nonexecutable_dist_is_copied_and_executes_without_changing_dist(self):
        script = ("#!" + sys.executable + "\n"
                  "import json, pathlib, sys\n"
                  "out = pathlib.Path(sys.argv[sys.argv.index('-out') + 1])\n"
                  "out.mkdir(mode=0o700)\n"
                  "snapshot = {'started_at': '2026-10-21T01:02:03Z', 'verified': 2, 'lanes': "
                  "[{'id':'r1','os':'linux','state':'verified'}, {'id':'r2','os':'linux','state':'verified'}, "
                  "{'id':'r3','os':'windows','state':'failed','reason':'receiver_unreachable'}], 'diagnostics': []}\n"
                  "(out/'snapshot.json').write_text(json.dumps(snapshot))\n"
                  "(out/'events.jsonl').write_text('{}\\n')\n"
                  "(out/'export-attestation.json').write_text('{}\\n')\n"
                  "print(json.dumps({'ok':True, 'original_chain':'verified', 'original_mac':'verified_at_export'}))\n")
        self.binary.write_bytes(script.encode())
        self.binary.chmod(0o400)
        self.rows["windows/transferctl.exe"] = hashlib.sha256(script.encode()).hexdigest()
        self.manifest.write_text("".join(value + "  " + name + "\n" for name, value in self.rows.items()), encoding="ascii")
        before = (self.binary.read_bytes(), stat.S_IMODE(self.binary.stat().st_mode))
        run = subprocess.run

        def actual_export(argv, **options):
            executable = Path(argv[0])
            self.assertNotEqual(executable, self.binary)
            self.assertEqual(executable.read_bytes(), before[0])
            self.assertEqual(stat.S_IMODE(executable.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(executable.parent.stat().st_mode), 0o700)
            return run(argv, **options)

        try:
            with mock.patch.object(publish.subprocess, "run", side_effect=actual_export), \
                 mock.patch.object(replay_site, "build_site", side_effect=self.fake_build):
                self.assertTrue(self.run_publish()["ok"])
            self.assertEqual((self.binary.read_bytes(), stat.S_IMODE(self.binary.stat().st_mode)), before)
            self.assertFalse(list(self.root.glob(".publish-replay-*")))
            self.assertFalse((self.work / ".publish-replay.lock").exists())
        finally:
            self.binary.chmod(0o600)

    def test_prepared_manifest_json_filename_is_supported_without_source_changes(self):
        public = self.source / "manifest.public.json"
        public.rename(self.source / "manifest.json")
        before = {item.name: item.read_bytes() for item in self.source.iterdir()}
        with mock.patch.object(publish.subprocess, "run", side_effect=self.fake_export), mock.patch.object(replay_site, "build_site", side_effect=self.fake_build):
            self.assertTrue(self.run_publish()["ok"])
        self.assertEqual(before, {item.name: item.read_bytes() for item in self.source.iterdir()})

    def test_export_failure_does_not_echo_private_request_or_replace_site(self):
        self.site.mkdir()
        sentinel = self.site / "keep"
        sentinel.write_bytes(b"old-public-site")
        with mock.patch.object(publish.subprocess, "run", return_value=subprocess.CompletedProcess([], 20, b"private output", b"private error")), mock.patch.object(replay_site, "build_site") as build:
            with self.assertRaisesRegex(publish.PublishError, "authentication or export failed") as error:
                self.run_publish()
            build.assert_not_called()
        self.assertNotIn("private output", str(error.exception))
        self.assertNotIn(str(self.source), str(error.exception))
        self.assertEqual(sentinel.read_bytes(), b"old-public-site")

    def test_scan_failure_preserves_old_site_and_removes_only_staging(self):
        self.site.mkdir()
        (self.site / "keep").write_bytes(b"old-public-site")
        with mock.patch.object(publish.subprocess, "run", side_effect=self.fake_export), mock.patch.object(replay_site, "build_site", side_effect=replay_site.SiteError("scan found forbidden content")):
            with self.assertRaisesRegex(publish.PublishError, "release validation failed"):
                self.run_publish(title="192.0.2.10")
        self.assertEqual((self.site / "keep").read_bytes(), b"old-public-site")
        self.assertFalse((self.site / "data").exists())
        self.assertFalse(list(self.root.glob(".publish-replay-*")))
        receipts = list(self.work.glob("publish-replay-*.scan.json"))
        self.assertEqual(len(receipts), 1)
        self.assertFalse(json.loads(receipts[0].read_bytes())["all_files_scanned"])

    def test_existing_scenario_rejected_before_process(self):
        self.site.mkdir()
        data = self.site / "data"
        scene = data / SCENARIO
        scene.mkdir(parents=True)
        for name in publish.FILES:
            (scene / name).write_bytes(b"{}")
        (data / "index.json").write_text(json.dumps({"schema": publish.SCHEMA, "scenarios": [{"id": SCENARIO}]}), encoding="utf-8")
        before = {name: (scene / name).read_bytes() for name in publish.FILES}
        with mock.patch.object(publish.subprocess, "run") as run:
            with self.assertRaisesRegex(publish.PublishError, "already exists"):
                self.run_publish()
            run.assert_not_called()
        self.assertEqual(before, {name: (scene / name).read_bytes() for name in publish.FILES})

    def test_existing_unlisted_private_file_rejected_without_opening(self):
        self.site.mkdir()
        data = self.site / "data"
        data.mkdir()
        (data / "index.json").write_text(json.dumps({"schema": publish.SCHEMA, "scenarios": []}), encoding="utf-8")
        (data / "private_key.pem").write_bytes(b"unit fixture never published")
        with mock.patch.object(publish.subprocess, "run") as run:
            with self.assertRaisesRegex(publish.PublishError, "unexpected existing"):
                self.run_publish()
            run.assert_not_called()

    def test_invalid_scenario_path_rejected(self):
        for value in ("../elsewhere", "/root/example", "bad", SCENARIO + "/child"):
            with self.subTest(value=value), self.assertRaises(publish.PublishError):
                publish.publish_replay(self.work, value, self.site, transferctl=self.binary)

    def test_existing_lock_is_not_removed(self):
        lock = self.work / ".publish-replay.lock"
        lock.write_bytes(b"another local operation")
        with self.assertRaisesRegex(publish.PublishError, "already running"):
            self.run_publish()
        self.assertEqual(lock.read_bytes(), b"another local operation")

    def second_source(self):
        identity = "20261021T010204Z-87654321"
        source = self.work / "scenario-runs" / identity
        shutil.copytree(self.source, source)
        return identity

    def test_batch_exports_all_then_builds_once_in_story_order(self):
        other = self.second_source()
        requests = [{"id": SCENARIO, "title": "Debugging", "description": "Recorded limit.", "kind": "debugging-case", "order": 3},
                    {"id": other, "title": "Normal", "description": "Recorded transfer.", "kind": "demo", "order": 0}]
        with mock.patch.object(publish.subprocess, "run", side_effect=self.fake_export), \
             mock.patch.object(replay_site, "build_site", side_effect=self.fake_build) as build:
            result = publish.publish_replay(self.work, requests, self.site, transferctl=self.binary)
        self.assertTrue(result["ok"])
        self.assertEqual(len(self.calls), 2)
        build.assert_called_once()
        catalog = json.loads((self.site / "data/index.json").read_bytes())
        self.assertEqual([row["id"] for row in catalog["scenarios"]], [other, SCENARIO])
        self.assertEqual([row["kind"] for row in catalog["scenarios"]], ["demo", "debugging-case"])
        self.assertEqual(len(result["entries"]), 2)
        self.assertNotIn("entry", result)

    def test_second_batch_export_failure_does_not_promote_partial_results(self):
        other = self.second_source()
        self.site.mkdir()
        (self.site / "keep").write_bytes(b"prior-public-build")
        count = 0
        def fail_second(argv, **options):
            nonlocal count
            count += 1
            return self.fake_export(argv, **options) if count == 1 else subprocess.CompletedProcess(argv, 20, b"", b"")
        with mock.patch.object(publish.subprocess, "run", side_effect=fail_second), mock.patch.object(replay_site, "build_site") as build:
            with self.assertRaisesRegex(publish.PublishError, "authentication or export failed"):
                publish.publish_replay(self.work, [{"id": SCENARIO}, {"id": other}], self.site, transferctl=self.binary)
            build.assert_not_called()
        self.assertEqual((self.site / "keep").read_bytes(), b"prior-public-build")
        self.assertFalse((self.site / "data").exists())
        self.assertFalse(list(self.root.glob(".publish-replay-*")))
        self.assertFalse((self.work / ".publish-replay.lock").exists())

    def test_batch_schema_duplicates_extra_fields_and_invalid_metadata_rejected(self):
        for requests in ([], [{"id": SCENARIO}, {"id": SCENARIO}], [{"id": SCENARIO, "url": "unlisted"}],
                         [{"id": SCENARIO, "kind": "other"}], [{"id": SCENARIO, "kind": []}], [{"id": SCENARIO, "kind": {}}], [{"id": SCENARIO, "order": True}],
                         [{"id": SCENARIO, "order": 4}], [{"id": SCENARIO, "title": 4}],
                         [{"id": SCENARIO, "kind": "debugging-case", "order": 0}]):
            with self.subTest(requests=requests), mock.patch.object(publish.subprocess, "run") as run:
                with self.assertRaises(publish.PublishError):
                    publish.publish_replay(self.work, requests, self.site, transferctl=self.binary)
                run.assert_not_called()
        path = self.work / "publish-batch.json"
        path.write_text(json.dumps({"schema": "capstone-publish-batch-v1", "scenarios": [{"id": SCENARIO, "kind": "demo", "order": 0}]}), encoding="utf-8")
        self.assertEqual(publish.load_batch(path)[0]["id"], SCENARIO)
        path.write_text(json.dumps({"schema": "capstone-publish-batch-v1", "scenarios": [{"id": SCENARIO}], "unexpected": True}), encoding="utf-8")
        with self.assertRaises(publish.PublishError):
            publish.load_batch(path)

    def test_batch_missing_second_evidence_is_preflight_failure(self):
        with mock.patch.object(publish.subprocess, "run") as run:
            with self.assertRaises(publish.PublishError):
                publish.publish_replay(self.work, [{"id": SCENARIO}, {"id": "20261021T010204Z-87654321"}], self.site, transferctl=self.binary)
            run.assert_not_called()
        self.assertFalse(self.site.exists())

    def test_cli_accepts_batch_and_single_metadata_without_constructing_transport(self):
        import demo
        common = ["--hosts", "hosts.json", "--known-hosts", "known_hosts.demo", "--identity-public", "dedicated.pub", "--dist", "dist"]
        single = demo.parser().parse_args(common + ["publish-replay", SCENARIO, "--title", "Normal", "--kind", "demo", "--order", "0"])
        self.assertEqual((single.scenario_id, single.kind, single.order), (SCENARIO, "demo", 0))
        batch = demo.parser().parse_args(common + ["publish-replay", "--batch-file", "publish-batch.json"])
        self.assertIsNone(batch.scenario_id)
        self.assertEqual(batch.batch_file, "publish-batch.json")

    def test_legacy_catalog_metadata_comes_from_recorded_public_state(self):
        base = {"lanes": [], "agents": [], "diagnostics": []}
        self.assertEqual(replay_site.narrative_metadata(base), ("demo", 0))
        self.assertEqual(replay_site.narrative_metadata({**base, "agents": [{"state": "quarantined"}]}), ("demo", 1))
        self.assertEqual(replay_site.narrative_metadata({**base, "lanes": [{"reason": "receiver_unreachable"}]}), ("demo", 2))
        self.assertEqual(replay_site.narrative_metadata({**base, "diagnostics": [{"code": "receiver_write_failed"}]}), ("debugging-case", 3))


if __name__ == "__main__":
    unittest.main()
