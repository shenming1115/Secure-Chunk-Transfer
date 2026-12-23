"""Offline compiler, publication scanning and atomic build tests."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import replay_site as site

SCENARIO = "20261021T000000Z-01234567"


def package(root, scenario=SCENARIO, title="Normal transfer"):
    root.mkdir()
    record = root / scenario
    record.mkdir()
    event = {"sequence": 1, "timestamp": "2026-10-21T00:00:00Z", "type": "result", "status": "completed", "reason": "not_recorded"}
    payload = json.dumps(event, separators=(",", ":"))
    event_hash = hashlib.sha256(("capstone-public-event-v1\n\n" + payload).encode()).hexdigest()
    snapshot = {"mode": "replay", "events": [event], "lanes": [], "receiver_status": []}
    snapshot_bytes = site.encoded(snapshot)
    (record / "snapshot.json").write_bytes(snapshot_bytes)
    (record / "events.jsonl").write_bytes((json.dumps({"sequence": 1, "previous_hash": "", "payload": payload, "event_hash": event_hash}) + "\n").encode())
    statement = {"schema": "capstone-replay-claims-v1", "algorithm": "ECDSA_P256_SHA256", "original_chain": "verified",
                 "original_mac": "verified_at_export", "snapshot_sha256": hashlib.sha256(snapshot_bytes).hexdigest()}
    (record / "export-attestation.json").write_bytes(site.encoded({"schema": "capstone-replay-attestation-v1", "algorithm": "ECDSA_P256_SHA256",
        "statement": json.dumps(statement), "public_key": "04" + "ab" * 64, "signature": "cd" * 64}))
    (root / "index.json").write_bytes(site.encoded({"schema": "capstone-replay-index-v1", "scenarios": [{
        "id": scenario, "title": title, "description": "A recorded local integration run.", "date": "2026-10-21",
        "receivers": [{"id": rid, "os": "not_recorded"} for rid in ("r1", "r2", "r3")],
        "verified": 3, "total": 3, "result": "all_verified"}]}))
    return root


class PublicationScanTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="replay-site-unit-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = Path(__file__).resolve().parents[2]

    def test_injected_literals_and_IPs_are_rejected(self):
        for value in ("192.0.2.10", "198.51.100.7", "192.0.2.2", "2001:db8::7", "AS64500", "/root/key", "C:\\Users\\Name",
                      "capdemo", "PRIVATE KEY", "token", "secret", "A" * 100, "/home/private/file", "D:\\Users\\Name",
                      "operator-host.example", "DOMAIN\\Alice"):
            with self.subTest(value=value):
                self.assertTrue(site.content_findings(json.dumps({"value": value}).encode(), "data/recording/snapshot.json"))

    def test_signature_hex_exception_is_field_and_file_bound(self):
        value = "ab" * 64
        self.assertFalse(site.content_findings(site.encoded({"signature": value}), "data/recording/export-attestation.json"))
        self.assertTrue(site.content_findings(site.encoded({"title": value}), "data/recording/export-attestation.json"))
        self.assertTrue(site.content_findings(site.encoded({"signature": value}), "data/recording/snapshot.json"))
        public = "04" + "ab" * 64
        self.assertFalse(site.content_findings(site.encoded({"public_key": public}), "data/recording/export-attestation.json"))
        self.assertTrue(site.content_findings(site.encoded({"title": public}), "data/recording/export-attestation.json"))
        self.assertTrue(site.content_findings(site.encoded({"public_key": public}), "data/recording/snapshot.json"))
        self.assertTrue(site.content_findings(site.encoded({"public_key": "05" + "ab" * 64}), "data/recording/export-attestation.json"))

    def test_URL_safe_base64_is_rejected_plain_and_after_JSON_decoding(self):
        value = "A" * 40 + "_" + "B" * 40 + "-" + "C" * 40
        findings = site.content_findings(site.encoded({"description": value}), "data/recording/snapshot.json")
        self.assertTrue(any(item["kind"] == "base64_like" for item in findings))
        encoded = json.dumps({"description": value}).replace("_", "\\u005f").replace("-", "\\u002d").encode()
        with self.assertRaises(site.SiteError):
            site.validate_public_json(site.decode(encoded))

    def test_vendor_reference_exception_is_exact_not_a_file_bypass(self):
        asset = self.repo / "internal/transferctl/consoleui/assets/vendor/three/three.core.js"
        data = asset.read_bytes()
        exceptions = []
        self.assertFalse(site.content_findings(data, "vendor/three/three.core.js", exceptions))
        self.assertEqual(len(exceptions), 5)
        self.assertEqual(len(site.VENDOR_URL_EXCEPTIONS), 5)
        self.assertTrue(site.content_findings(data + b"\n// token\n", "vendor/three/three.core.js"))
        # Even a harmless edit invalidates every whole-file-bound exception.
        modified_exceptions = []
        modified = site.content_findings(data + b"\n// altered source identity\n", "vendor/three/three.core.js", modified_exceptions)
        self.assertEqual(modified_exceptions, [])
        self.assertEqual(sum(row["kind"] == "base64_like" for row in modified), 5)
        other = ("\n// https://example.invalid/" + "A" * 40 + "_" + "B" * 40 + "-" + "C" * 40).encode()
        self.assertTrue(site.content_findings(data + other, "vendor/three/three.core.js"))

    def test_data_unknown_file_is_rejected(self):
        data = package(self.root / "data")
        (data / "private.pem").write_text("excluded", encoding="utf-8")
        with self.assertRaises(site.SiteError):
            site.public_data(data)

    def test_unknown_fields_and_encoded_private_fields_are_rejected(self):
        for value in ({"private_key": "unlisted"}, {"statement": '{"private_key":"unlisted"}'}, {"payload": '{"credentials":"unlisted"}'}):
            with self.subTest(value=value):
                with self.assertRaises(site.SiteError):
                    site.validate_public_json(value)

    def test_JSON_escapes_cannot_hide_sensitive_values(self):
        for data in (b'{"description":"\\u0031\\u0039\\u0032.0.2.8"}', b'{"description":"\\u0074oken"}',
                     b'{"description":"\\u002fhome/private/file"}'):
            with self.subTest(data=data):
                with self.assertRaises(site.SiteError):
                    site.validate_public_json(site.decode(data))

    def test_index_rejects_duplicate_and_unknown_fields(self):
        data = package(self.root / "data")
        value = site.decode((data / "index.json").read_bytes())
        value["scenarios"].append(value["scenarios"][0])
        with self.assertRaises(site.SiteError):
            site.validate_index(value)
        value["scenarios"].pop()
        value["scenarios"][0]["private_key"] = "rejected"
        with self.assertRaises(site.SiteError):
            site.validate_index(value)

    def test_contextual_identity_fields_cannot_publish_private_values(self):
        data = package(self.root / "data")
        out = self.root / "site"
        site.build_site(self.repo, data, out)
        before = {path.relative_to(out).as_posix(): path.read_bytes() for path in out.rglob("*") if path.is_file()}
        path = data / SCENARIO / "snapshot.json"
        original = site.decode(path.read_bytes())
        cases = {
            "agent_id": lambda value: value["events"][0].update(agent_id="alice"),
            "lane_id": lambda value: value["events"][0].update(lane_id="receiver-host"),
            "session_id": lambda value: value.update(session_id="private-session"),
            "agent_alias": lambda value: value.update(agents=[{"id": "operator-host"}]),
            "os_detail": lambda value: value.update(lanes=[{"id": "r1", "os_detail": "DOMAIN\\Alice"}]),
            "event_extra_text": lambda value: value["events"][0].update(description="alice"),
            "timestamp": lambda value: value["events"][0].update(timestamp="operator-host"),
            "diagnostic_prose": lambda value: value.update(diagnostics=[{"code": "receiver_write_failed", "message": "alice"}]),
            "nested_identity": lambda value: value["events"][0].update(agent_id={"status": "healthy"}),
        }
        for name, mutate in cases.items():
            with self.subTest(name=name):
                value = json.loads(json.dumps(original))
                mutate(value)
                path.write_bytes(site.encoded(value))
                with self.assertRaises(site.SiteError):
                    site.build_site(self.repo, data, out)
                self.assertEqual(before, {item.relative_to(out).as_posix(): item.read_bytes() for item in out.rglob("*") if item.is_file()})
        path.write_bytes(site.encoded(original))
        self.assertEqual(site.build_site(self.repo, data, out)["exit_code"], 0)

    def test_compiler_removes_only_bounded_adapters(self):
        asset = self.repo / "internal/transferctl/consoleui/assets/session.js"
        before = asset.read_text(encoding="utf-8")
        compiled = site.compile_renderer(before)
        self.assertIn("function renderAgents(data)", compiled)
        self.assertIn("function renderTimeline()", compiled)
        for forbidden in ("/api/", "showLogin", "loginPending", "csrf", "secret", "token"):
            self.assertNotIn(forbidden, compiled)
        self.assertEqual(site.content_findings(compiled.encode(), "session.js"), [])
        with self.assertRaises(site.SiteError):
            site.compile_renderer(before.replace("static-live-poll:end", "changed-boundary"))

    def test_HTML_has_no_access_form_and_retains_views(self):
        asset = self.repo / "internal/transferctl/consoleui/assets/session.html"
        compiled = site.compile_html(asset.read_text(encoding="utf-8"))
        self.assertNotIn("login", compiled)
        self.assertNotIn("logout", compiled)
        self.assertNotIn("/api/", compiled)
        for view in ("overview", "timeline", "agents", "inspector"):
            self.assertIn(f'id="{view}-view"', compiled)

    def test_build_is_scanned_and_repeat_uses_existing_data(self):
        data = package(self.root / "data")
        out = self.root / "site"
        first = site.build_site(self.repo, data, out)
        self.assertEqual(first["exit_code"], 0)
        self.assertEqual(first["findings"], [])
        self.assertEqual(len(first["code_exceptions"]), 5)
        second = site.build_site(self.repo, out / "data", out)
        self.assertEqual(second["files"], first["files"])
        self.assertFalse(list(self.root.glob(".replay-build-*")))

    def test_legacy_catalog_migration_changes_only_unsigned_index(self):
        data = package(self.root / "data")
        signed_before = {name: (data / SCENARIO / name).read_bytes() for name in site.DATA_FILES}
        out = self.root / "site"
        site.build_site(self.repo, data, out)
        catalog = site.decode((out / "data/index.json").read_bytes())
        self.assertEqual((catalog["scenarios"][0]["kind"], catalog["scenarios"][0]["order"]), ("demo", 0))
        self.assertEqual(signed_before, {name: (out / "data" / SCENARIO / name).read_bytes() for name in site.DATA_FILES})
        self.assertEqual(signed_before, {name: (data / SCENARIO / name).read_bytes() for name in site.DATA_FILES})

    def test_optional_public_links_exact_schema_and_unsafe_URL_rejection(self):
        base = {"schema": "capstone-replay-site-config-v1", "report_url": "", "source_url": ""}
        self.assertEqual(site.validate_config(base), base)
        for url in ("https://example.org", "https://github.com/public/project", "https://example.org/report.pdf"):
            with self.subTest(url=url):
                self.assertEqual(site.validate_config({**base, "report_url": url})["report_url"], url)
        for url in ("http://example.org", "javascript:alert(1)", "https://192.0.2.3/report", "https://[2001:db8::1]/",
                    "https://alice@example.org/report", "https://example.org:443/report", "https://example.org/?a=b",
                    "https://example.org/#part", "https://localhost/report", "https://example.org/transfer-secret.txt",
                    "https://example.org/%74oken", "https://example.org/" + "A" * 100,
                    "https://example.org/192%2e0%2e2%2e3", "https://example.org/a\\b", "https://example.org/ bad"):
            with self.subTest(url=url), self.assertRaises(site.SiteError):
                site.validate_config({**base, "report_url": url})
        with self.assertRaises(site.SiteError):
            site.validate_config({**base, "private_key": "not permitted"})
        with self.assertRaises(site.SiteError):
            site.validate_config({**base, "schema": "other"})

    def test_public_config_preserved_and_scanned_on_rebuild(self):
        data = package(self.root / "data")
        out = self.root / "site"
        site.build_site(self.repo, data, out)
        configuration = {"schema": "capstone-replay-site-config-v1", "report_url": "https://example.org/report.pdf", "source_url": "https://github.com/public/project"}
        (out / "config.json").write_bytes(site.encoded(configuration))
        report = site.build_site(self.repo, out / "data", out)
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(site.decode((out / "config.json").read_bytes()), configuration)
        self.assertFalse((out / "PUBLISH.md").exists())
        self.assertTrue((out / "404.html").is_file())
        (out / "config.json").write_bytes(site.encoded({**configuration, "report_url": "http://example.org"}))
        scan = site.scan_site(out)
        self.assertEqual(scan["exit_code"], 20)
        self.assertTrue(any(item["kind"] == "public_config_schema_or_URL_rejected" for item in scan["findings"]))

    def test_kind_and_order_are_paired_and_debugging_last(self):
        data = package(self.root / "data")
        catalog = site.decode((data / "index.json").read_bytes())
        row = catalog["scenarios"][0]
        for values in ({"kind": "demo"}, {"order": 0}, {"kind": "debugging-case", "order": 0}, {"kind": [], "order": 0}, {"kind": {}, "order": 0}, {"kind": "demo", "order": True}, {"kind": "demo", "order": 4}):
            with self.subTest(values=values), self.assertRaises(site.SiteError):
                site.validate_index({**catalog, "scenarios": [{**row, **values}]})
        self.assertEqual(site.validate_index({**catalog, "scenarios": [{**row, "kind": "debugging-case", "order": 3}]})[0]["order"], 3)

    def test_failed_scan_leaves_previous_artifact_byte_identical(self):
        data = package(self.root / "data")
        out = self.root / "site"
        site.build_site(self.repo, data, out)
        before = {p.relative_to(out).as_posix(): p.read_bytes() for p in out.rglob("*") if p.is_file()}
        (data / SCENARIO / "snapshot.json").write_text('{"injected":"192.0.2.9"}', encoding="utf-8")
        with self.assertRaises(site.SiteError):
            site.build_site(self.repo, data, out)
        self.assertEqual(before, {p.relative_to(out).as_posix(): p.read_bytes() for p in out.rglob("*") if p.is_file()})

    def test_first_failed_scan_leaves_no_deployable_directory(self):
        data = package(self.root / "data", title="Unexpected token")
        out = self.root / "site"
        with self.assertRaises(site.SiteError) as context:
            site.build_site(self.repo, data, out)
        self.assertFalse(out.exists())
        report = context.exception.scan_report
        self.assertEqual(report["exit_code"], 20)
        self.assertFalse(report["deployable_artifact_created"])
        self.assertTrue(any(row["kind"] == "sensitive_literal" and row["file"] == "data/index.json" for row in report["findings"]))

    def test_URL_safe_base64_scan_preserves_previous_artifact(self):
        data = package(self.root / "data")
        out = self.root / "site"
        site.build_site(self.repo, data, out)
        before = {path.relative_to(out).as_posix(): path.read_bytes() for path in out.rglob("*") if path.is_file()}
        catalog = site.decode((data / "index.json").read_bytes())
        catalog["scenarios"][0]["description"] = "A" * 40 + "_" + "B" * 40 + "-" + "C" * 40
        (data / "index.json").write_bytes(site.encoded(catalog))
        with self.assertRaises(site.SiteError) as context:
            site.build_site(self.repo, data, out)
        self.assertTrue(any(row["kind"] == "base64_like" for row in context.exception.scan_report["findings"]))
        self.assertEqual(before, {path.relative_to(out).as_posix(): path.read_bytes() for path in out.rglob("*") if path.is_file()})
        self.assertFalse(list(self.root.glob(".replay-build-*")))

    def test_promotion_failure_restores_previous_artifact(self):
        data = package(self.root / "data")
        out = self.root / "site"
        site.build_site(self.repo, data, out)
        before = (out / "index.html").read_bytes()
        real_rename = site.os.rename
        def fail_stage(source, destination):
            if Path(source).name.startswith(".replay-build-stage-"):
                raise OSError("test promotion failure")
            return real_rename(source, destination)
        with mock.patch.object(site.os, "rename", side_effect=fail_stage):
            with self.assertRaises(OSError):
                site.build_site(self.repo, data, out)
        self.assertEqual((out / "index.html").read_bytes(), before)
        self.assertFalse(list(self.root.glob(".replay-build-*")))

    def test_concurrent_destination_lock_rejects_before_reading_or_mutation(self):
        data = package(self.root / "data")
        out = self.root / "site"
        site.build_site(self.repo, data, out)
        before = (out / "index.html").read_bytes()
        lock = site.build_lock_path(out)
        lock.write_bytes(b"another-build")
        with mock.patch.object(site, "public_data", side_effect=AssertionError("must reject before reading")):
            with self.assertRaises(site.SiteError) as context:
                site.build_site(self.repo, data, out)
        self.assertEqual(context.exception.scan_report["findings"], [{"kind": "static_destination_locked"}])
        self.assertEqual((out / "index.html").read_bytes(), before)
        self.assertEqual(lock.read_bytes(), b"another-build")

    def test_static_not_found_page_uses_shared_design_and_retains_public_data(self):
        data = package(self.root / "data")
        before = {name: (data / SCENARIO / name).read_bytes() for name in site.DATA_FILES}
        out = self.root / "site"
        result = site.build_site(self.repo, data, out)
        self.assertEqual(result["exit_code"], 0)
        self.assertNotIn("PUBLISH.md", site.ROOT_FILES)
        self.assertIn("404.html", site.ROOT_FILES)
        self.assertFalse((out / "PUBLISH.md").exists())
        page = (out / "404.html").read_text(encoding="utf-8")
        self.assertEqual(page, (self.repo / "internal/transferctl/consoleui/assets/session-not-found.html").read_text(encoding="utf-8"))
        for value in ('class="catalog-shell"', 'class="catalog-intro"', 'href="/session.css"', 'href="/session-catalog.css"', '<h1>Page not found</h1>', 'href="/">Return to recorded runs</a>'):
            self.assertIn(value, page)
        self.assertNotIn("<script", page)
        self.assertNotIn("style=", page)
        self.assertEqual(site.content_findings(page.encode(), "404.html"), [])
        self.assertEqual(before, {name: (out / "data" / SCENARIO / name).read_bytes() for name in site.DATA_FILES})
        manifest = (out / "PUBLICATION-SHA256SUMS").read_text(encoding="ascii")
        self.assertIn("  404.html\n", manifest)
        self.assertNotIn("  PUBLISH.md\n", manifest)

    def test_not_found_page_is_covered_by_the_unmodified_global_CSP(self):
        data = package(self.root / "data")
        out = self.root / "site"
        site.build_site(self.repo, data, out)
        headers = (out / "_headers").read_text(encoding="utf-8")
        self.assertEqual(headers, site.HEADERS)
        self.assertTrue(headers.startswith("/*\n"))
        self.assertIn("script-src 'self'", headers.split("/data/*", 1)[0])
        self.assertIn("object-src 'none'", headers.split("/data/*", 1)[0])
        self.assertNotIn("unsafe-", headers)

    def test_headers_forbid_execution_relaxation(self):
        self.assertIn("default-src 'self'", site.HEADERS)
        self.assertIn("script-src 'self'", site.HEADERS)
        self.assertIn("form-action 'none'", site.HEADERS)
        self.assertIn("Referrer-Policy: no-referrer", site.HEADERS)
        self.assertNotIn("unsafe-", site.HEADERS)


if __name__ == "__main__":
    unittest.main()
