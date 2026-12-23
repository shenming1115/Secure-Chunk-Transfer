#!/usr/bin/env python3
"""Offline tests for the display-only progress module. No host, SSH or network access."""
import argparse
import contextlib
import datetime as dt
import gzip
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

import demo
import progress

LANES = ("r1", "r2", "r3")
AGENTS = ("a1", "a2", "a3", "a4")
FIXTURES = Path(__file__).resolve().parents[2] / "internal" / "transferctl" / "testdata" / "session"
T0 = dt.datetime(2026, 11, 2, 8, 0, 0, tzinfo=dt.timezone.utc)
ANSI = re.compile(r"\x1b")


def stamp(seconds):
    return (T0 + dt.timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def synthetic_run(total_chunks=1024, rates=None, malicious=True, fail_lane=None, finalize_seconds=None):
    """Yield (seconds, event) for one one-to-many transfer, in timestamp order.

    rates: chunks per second per lane. finalize_seconds: whole-file verification
    time per lane after its last chunk (the Receiver async finalization window).
    """
    rates = rates or {"r1": 40.0, "r2": 20.0, "r3": 16.0}
    finalize_seconds = finalize_seconds or {"r1": 4.0, "r2": 9.0, "r3": 12.0}
    rows = [(0.0, {"type": "multi_receiver_session", "status": "active", "metrics": {"receivers": list(LANES)}})]
    for lane in LANES:
        attempt_two = set()
        stop_at = total_chunks // 3 if lane == fail_lane else total_chunks
        for index in range(stop_at):
            at = 0.2 + index / rates[lane]
            agent = AGENTS[index % 4]
            rows.append((at - 0.05, {"type": "assignment", "agent_id": agent, "attempt": 1, "chunk_index": index,
                                     "metrics": {"receiver_id": lane}}))
            if malicious and agent == "a4" and index < 12 and lane == "r3":
                rows.append((at, {"type": "result", "agent_id": "a4", "status": "rejected", "reason": "hash_mismatch",
                                  "chunk_index": index, "attempt": 1, "metrics": {"receiver_id": lane}}))
                rows.append((at + 0.01, {"type": "assignment", "agent_id": "a1", "attempt": 2, "chunk_index": index,
                                         "metrics": {"receiver_id": lane}}))
                attempt_two.add(index)
                agent = "a1"
            rows.append((at + 0.02, {"type": "result", "agent_id": agent, "status": "completed", "chunk_index": index,
                                     "attempt": 2 if index in attempt_two else 1, "metrics": {"receiver_id": lane}}))
        if lane == fail_lane:
            end = 0.2 + stop_at / rates[lane]
            rows.append((end + 1, {"type": "receiver_lane_paused", "status": "paused", "reason": "status_probe_failed",
                                   "metrics": {"receiver_id": lane}}))
            rows.append((end + 30, {"type": "receiver_lane_final", "status": "failed", "reason": "receiver_unreachable",
                                    "metrics": {"receiver_id": lane}}))
        else:
            end = 0.2 + total_chunks / rates[lane] + finalize_seconds[lane]
            rows.append((end, {"type": "receiver_lane_final", "status": "verified", "bytes": total_chunks * (1 << 20),
                               "metrics": {"receiver_id": lane, "blake3": "0" * 64}}))
    last = max(at for at, _ in rows)
    for second in range(0, int(last) + 1, 2):
        for agent in AGENTS:
            bad = malicious and agent == "a4" and second >= 2
            rows.append((second + 0.5, {"type": "agent_trust_snapshot", "agent_id": agent,
                                        "status": "quarantined" if bad else "healthy",
                                        "metrics": {"security_trust": 0.23 if bad else 1, "operational_reliability": 1}}))
    if malicious:
        rows.append((1.0, {"type": "quarantine", "agent_id": "a4", "status": "quarantined", "reason": "hash_mismatch",
                           "metrics": {"receiver_id": "r3"}}))
    verified = 3 - (fail_lane is not None)
    rows.append((last + 1, {"type": "multi_receiver_final", "status": "verified" if verified == 3 else "partial",
                            "metrics": {"receivers": 3, "verified_receivers": verified}}))
    rows.sort(key=lambda row: row[0])
    for at, event in rows:
        yield at, {"timestamp": stamp(at), "session_id": "s" * 32, **event}


def model(total_chunks=1024):
    return progress.TransferModel(LANES, AGENTS, total_chunks, 1 << 20, total_chunks << 20)


def replay(events, until=None):
    built = model()
    for at, event in events:
        if until is not None and at > until:
            break
        built.feed(event)
    return built


class FakeTTY(io.StringIO):
    encoding = "utf-8"

    def isatty(self):
        return True


class RedactionTest(unittest.TestCase):
    def test_addresses_urls_and_credentials_never_displayed(self):
        text = progress.redact("dial http://10.1.2.3:8443/status?session_id=x from 192.168.0.9 fe80::1 token=abc secret: s1 ok")
        for leaked in ("10.1.2.3", "192.168.0.9", "fe80::1", "abc", "s1", "session_id=x"):
            self.assertNotIn(leaked, text)
        self.assertIn("ok", text)

    def test_loopback_and_times_are_kept(self):
        self.assertEqual(progress.redact("ssh -L 8788:127.0.0.1:8788 http://127.0.0.1:8788/ 12:01:02"),
                         "ssh -L 8788:127.0.0.1:8788 http://127.0.0.1:8788/ 12:01:02")

    def test_control_sequences_removed(self):
        self.assertNotRegex(progress.redact("a\x1b[2Jb\x07c"), ANSI)


class ModelReplayTest(unittest.TestCase):
    def test_one_gib_progress_rate_and_eta(self):
        events = list(synthetic_run())
        built = replay(events, until=12.7)
        view = {lane["id"]: lane for lane in built.snapshot(T0 + dt.timedelta(seconds=12.7))["lanes"]}
        self.assertEqual(view["r1"]["done"], 500)
        self.assertEqual(view["r1"]["total"], 1024)
        self.assertAlmostEqual(view["r1"]["fraction"], 500 / 1024)
        self.assertAlmostEqual(view["r1"]["rate"] / (1 << 20), 40.0, delta=2.0)
        self.assertAlmostEqual(view["r1"]["eta"], (1024 - 500) / 40.0, delta=1.0)
        self.assertAlmostEqual(view["r2"]["rate"] / (1 << 20), 20.0, delta=1.5)
        self.assertEqual(view["r3"]["state"], "transferring")
        self.assertEqual(view["r3"]["rejected"], 3)
        self.assertEqual(view["r3"]["retransmits"], 3)

    def test_inferred_finalizing_then_verified(self):
        events = list(synthetic_run())
        # r1 sent its last chunk at ~25.8 s and verifies the whole file 4 s later.
        built = replay(events, until=27.0)
        lane = built.lane_view(built.lanes["r1"], T0 + dt.timedelta(seconds=27))
        self.assertEqual((lane["state"], lane["finalizing_source"], lane["eta"]), ("finalizing", "inferred", None))
        built = replay(events, until=31.0)
        self.assertEqual(built.lanes["r1"].status, "verified")
        self.assertIn("r1 lane verified", " ".join(row[2] for row in built.recent))

    def test_log_confirms_finalizing(self):
        built = replay(synthetic_run(), until=27.0)
        built.feed_log_line("2026/11/02 08:00:27 LANE_FINALIZING receiver=r1 session=x deadline=2026-11-02T08:05:00Z")
        lane = built.lane_view(built.lanes["r1"], T0 + dt.timedelta(seconds=27))
        self.assertEqual(lane["finalizing_source"], "LANE_FINALIZING")
        self.assertIn("r1 finalizing: verifying whole file", built.recent[-1][2])
        built.feed_log_line("LANE_FINALIZING receiver=r1 session=x")
        self.assertEqual(sum("finalizing" in row[2] for row in built.recent), 1)

    def test_paused_then_failed_lane_with_reason(self):
        events = list(synthetic_run(fail_lane="r3"))
        built = replay(events, until=24.0)
        self.assertEqual(built.lane_view(built.lanes["r3"], T0 + dt.timedelta(seconds=24))["state"], "paused")
        built = replay(events)
        snap = built.snapshot(built.last_event)
        lane = snap["lanes"][2]
        self.assertEqual((lane["state"], lane["reason"]), ("failed", "receiver_unreachable"))
        self.assertTrue(snap["all_terminal"])
        self.assertEqual(snap["session_final"][0], "partial")

    def test_agents_trust_and_counts(self):
        built = replay(synthetic_run())
        a4 = built.agents["a4"]
        self.assertEqual((a4.status, a4.security), ("quarantined", 0.23))
        self.assertEqual(sum(agent.completed for agent in built.agents.values()), 3 * 1024)
        self.assertEqual(a4.rejected, 3)

    def test_recorded_fixtures(self):
        expected = {"normal": ("verified", "verified", "verified"), "malicious": ("verified", "verified", "verified"),
                    "blackhole": ("verified", "verified", "failed")}
        for name, states in expected.items():
            with self.subTest(fixture=name):
                manifest = json.loads((FIXTURES / (name + ".manifest.public.json")).read_text(encoding="utf-8"))
                built = progress.TransferModel(LANES, AGENTS, manifest["total_chunks"], manifest["chunk_size"], manifest["total_file_size"])
                with gzip.open(FIXTURES / (name + ".events.jsonl.gz"), "rt", encoding="utf-8") as stream:
                    for line in stream:
                        built.feed(json.loads(line))
                snap = built.snapshot(built.last_event)
                self.assertEqual(tuple(lane["state"] for lane in snap["lanes"]), states)
                if name == "blackhole":
                    self.assertEqual(snap["lanes"][2]["reason"], "receiver_unreachable")
                if name == "malicious":
                    self.assertEqual(built.agents["a4"].status, "quarantined")
                    self.assertEqual(snap["lanes"][2]["rejected"] + snap["lanes"][1]["rejected"] + snap["lanes"][0]["rejected"], 3)


class RenderTest(unittest.TestCase):
    def test_panel_fits_wide_and_narrow_terminals(self):
        built = replay(synthetic_run(fail_lane="r3"), until=27.0)
        snap = built.snapshot(T0 + dt.timedelta(seconds=27))
        for width in (120, 80, 50, 32):
            lines = progress.render_panel(snap, width, 24, progress._Glyphs(True), 27, "transfer", "*")
            self.assertTrue(all(progress.display_width(line) < width for line in lines), width)
            self.assertLess(len(lines), 24)
        wide = "\n".join(progress.render_panel(snap, 120, 40, progress._Glyphs(True), 27, "transfer", "*"))
        self.assertIn("finalizing: verifying whole file (inferred)", wide)
        self.assertIn("paused", wide)
        self.assertIn("ETA", wide)

    def test_short_terminal_limits_rows(self):
        snap = replay(synthetic_run(), until=5).snapshot(T0 + dt.timedelta(seconds=5))
        self.assertLessEqual(len(progress.render_panel(snap, 100, 8, progress._Glyphs(False), 5, "transfer", "|")), 6)


def write_run_dir(root, total_chunks=64):
    work = Path(root)
    (work / "manifest.json").write_text(json.dumps({"total_chunks": total_chunks, "chunk_size": 1 << 20,
                                                    "total_file_size": total_chunks << 20}), encoding="utf-8")
    return work


class FacadeTest(unittest.TestCase):
    def drive(self, mode, stream, total=64, fail_lane=None):
        with tempfile.TemporaryDirectory() as root:
            work = write_run_dir(root, total)
            display = progress.Progress(mode, stream=stream, interval=0.01)
            events = list(synthetic_run(total_chunks=total, rates={"r1": 64, "r2": 32, "r3": 32}, fail_lane=fail_lane,
                                        finalize_seconds={"r1": 1, "r2": 1, "r3": 1}))
            with display.stage("push") as step:
                with display.files("r2", [work / "manifest.json"]):
                    pass
                display.host("r2", "ok", "uploaded; all SHA-256 verified via 10.9.8.7")
                step.done(0)
            with display.stage("transfer") as step:
                with display.transfer_panel(work, LANES, AGENTS, dashboard=True):
                    with open(work / "events.jsonl", "a", encoding="utf-8") as log:
                        # Sample mid-transfer, inside r1's finalization window, then the rest.
                        for until in (1.0, 2.25, None):
                            if until != 1.0:
                                log.write("1}\n")  # completes the half-written line read by the previous tick
                            for _, event in [row for row in events if until is None or row[0] <= until]:
                                log.write(json.dumps(event) + "\n")
                            events = [row for row in events if until is not None and row[0] > until]
                            if until is not None:
                                log.write('{"partial": ')
                            log.flush()
                            display._call("_ingest")
                            display._call("_transfer_transitions")
                            display._call("_tick")
                step.done(1 if fail_lane else 0)
            (work / "demo-report.json").write_text(json.dumps({"source_sha256": "a" * 64, "lanes": {
                rid: {"status": "FAIL" if rid == fail_lane else "PASS", "sha256": "b" * 64 if rid == fail_lane else "a" * 64,
                      "elapsed_seconds": 3.0, "lane_summary": {"status": "failed" if rid == fail_lane else "verified",
                                                               "reason": "receiver_unreachable" if rid == fail_lane else "none",
                                                               "rejected": "3", "requeues": "4"}} for rid in LANES}}), encoding="utf-8")
            display.summary(work, LANES, AGENTS)
            display.close()
            return display

    def test_plain_mode_has_no_ansi_and_reports_everything(self):
        out = io.StringIO()
        display = self.drive("plain", out, fail_lane="r3")
        text = out.getvalue()
        self.assertEqual(display.mode, "plain")
        self.assertNotRegex(text, ANSI)
        for expected in ("> push", "OK push", "files 1/1", "> transfer", "r1 64/64 100% verified", "failed:receiver_unreachable",
                         "summary", "MISMATCH", "match", "run directory:", "live dashboard: ssh -L 8788:127.0.0.1:8788",
                         "a4  S 0.230  O 1.000  quarantined"):
            self.assertIn(expected, text)
        self.assertNotIn("10.9.8.7", text)

    def test_auto_mode_is_plain_without_tty(self):
        self.assertEqual(progress.Progress("auto", stream=io.StringIO()).mode, "plain")
        self.assertEqual(progress.Progress("auto", stream=FakeTTY()).mode, "live")

    def test_live_mode_restores_cursor_and_shows_finalizing(self):
        out = FakeTTY()
        self.assertEqual(self.drive("live", out).errors, 0)
        text = out.getvalue()
        self.assertIn("\x1b[?25l", text)
        self.assertTrue(text.endswith("\x1b[?25h") or "\x1b[?25h" in text[-200:])
        self.assertIn("✓ push", text)
        self.assertIn("finalizing", text)

    def test_render_failure_degrades_to_plain_without_raising(self):
        out = FakeTTY()
        with mock.patch.object(progress, "render_panel", side_effect=RuntimeError("boom")):
            display = self.drive("live", out)
        self.assertEqual(display.mode, "plain")
        text = out.getvalue()
        self.assertIn("progress display error (RuntimeError); continuing with plain output", text)
        self.assertIn("\x1b[?25h", text)

    def test_broken_stream_degrades_to_off(self):
        class Broken(FakeTTY):
            def write(self, text):
                raise OSError("terminal gone")
        display = self.drive("live", Broken())
        self.assertEqual(display.mode, "off")


class DemoIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.saved = demo.PROGRESS

    def tearDown(self):
        demo.PROGRESS = self.saved

    def test_staged_preserves_return_codes_and_exceptions_when_display_breaks(self):
        broken = progress.Progress("live", stream=FakeTTY(), interval=0.01)
        demo.PROGRESS = broken
        tool = mock.Mock()
        tool.work = Path(tempfile.gettempdir()) / "progress-test-missing"
        with mock.patch.object(progress.Progress, "_phase_start", side_effect=RuntimeError("display bug")), \
                mock.patch.object(progress.Progress, "_line", side_effect=RuntimeError("display bug")):
            tool.verify.return_value = 1
            self.assertEqual(demo.staged(tool, "verify"), 1)
            tool.run.return_value = 0
            self.assertEqual(demo.staged(tool, "run"), 0)
            tool.keygen.side_effect = demo.DemoError("real failure")
            with self.assertRaisesRegex(demo.DemoError, "real failure"):
                demo.staged(tool, "keygen")
            tool.push.side_effect = KeyboardInterrupt
            with self.assertRaises(KeyboardInterrupt):
                demo.staged(tool, "push")
        broken.close()

    def test_off_mode_is_inert(self):
        demo.PROGRESS = progress.create("off")
        tool = mock.Mock()
        tool.collect.return_value = None
        self.assertIsNone(demo.staged(tool, "collect"))
        self.assertIs(demo.PROGRESS, progress.NULL)

    def test_missing_module_fallback_is_inert(self):
        fallback = demo._NoProgress()
        with fallback.stage("x") as step:
            step.done(1)
        with fallback.transfer_panel(Path("."), LANES, AGENTS, True):
            fallback.host("r1", "ok", "x")
        fallback.close()

    def test_parser_progress_option(self):
        base = ["--hosts", "h", "--known-hosts", "k", "--identity-public", "i.pub", "--dist", "d"]
        self.assertEqual(demo.parser().parse_args(base + ["check"]).progress, "auto")
        self.assertEqual(demo.parser().parse_args(base + ["--progress", "plain", "check"]).progress, "plain")
        with self.assertRaises(SystemExit), mock.patch("sys.stderr", io.StringIO()):
            demo.parser().parse_args(base + ["--progress", "fancy", "check"])

    def test_main_exit_code_unchanged_and_progress_closed(self):
        base = ["--hosts", "h", "--known-hosts", "k", "--identity-public", "i.pub", "--dist", "d"]
        for mode in ("auto", "live", "plain", "off"):
            with self.subTest(mode=mode), mock.patch.object(demo.sys, "platform", "win32"), \
                    mock.patch("sys.stderr", io.StringIO()) as err:
                self.assertEqual(demo.main(base + ["--progress", mode, "check"]), 20)
                self.assertIn("deployment CLI must be run by the user on the Linux DC", err.getvalue())
                self.assertTrue(demo.PROGRESS is progress.NULL or demo.PROGRESS.closed)


class ConsoleLogTest(unittest.TestCase):
    """Round 2 item 1: live mode keeps the existing stdout JSON off the screen, verbatim in a 0600 log."""

    def run_live(self, stdout, present=False, set_path=True, passthrough_text=None):
        err = FakeTTY()
        with tempfile.TemporaryDirectory() as root, mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", err):
            display = progress.Progress("live", stream=err, interval=0.01, present=present)
            with display.stage("stop"):
                print(json.dumps({"results": {"r1:receiver": {"state": "stopped"}}, "errors": []}, indent=2))
                if passthrough_text:
                    with display.passthrough():
                        print(passthrough_text)
                if set_path:
                    display.console_log(root)
                print("scenario fault_effective=null")
                print("STOP on stderr", file=sys.stderr)
            display.close()
            self.assertEqual(display.errors, 0)
            log = Path(root) / progress.CONSOLE_LOG
            content = log.read_text(encoding="utf-8") if log.exists() else None
            mode = log.stat().st_mode & 0o777 if log.exists() else None
            return err.getvalue(), content, mode, root

    def test_live_tty_stdout_goes_to_console_log_verbatim(self):
        out = FakeTTY()
        screen, content, mode, root = self.run_live(out)
        expected = json.dumps({"results": {"r1:receiver": {"state": "stopped"}}, "errors": []}, indent=2) + "\nscenario fault_effective=null\n"
        self.assertEqual(content, expected)
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn('"results"', screen)
        self.assertIn("STOP on stderr", screen)
        self.assertIn("full output: " + str(Path(root) / progress.CONSOLE_LOG), screen)
        if os.name == "posix":
            self.assertEqual(mode, 0o600)

    def test_credential_passthrough_never_written_to_log(self):
        out = FakeTTY()
        token = "A" * 43
        _, content, _, _ = self.run_live(out, passthrough_text=token)
        self.assertIn(token, out.getvalue())
        self.assertNotIn(token, content)

    def test_redirected_stdout_is_not_diverted(self):
        out = io.StringIO()
        _, content, _, _ = self.run_live(out)
        self.assertIn('"results"', out.getvalue())
        self.assertIsNone(content)

    def test_without_any_log_path_output_is_never_lost(self):
        out = FakeTTY()
        _, content, _, _ = self.run_live(out, set_path=False)
        self.assertIsNone(content)
        self.assertIn("scenario fault_effective=null", out.getvalue())

    def test_plain_mode_leaves_stdout_untouched(self):
        out, err = FakeTTY(), io.StringIO()
        with mock.patch("sys.stdout", out):
            display = progress.Progress("plain", stream=err, interval=0.01)
            with display.stage("verify"):
                print('{"lanes": {}}')
            display.close()
        self.assertEqual(out.getvalue(), '{"lanes": {}}\n')
        self.assertNotRegex(err.getvalue(), ANSI)


class PresentTest(unittest.TestCase):
    """Round 2 item 2: --present hides paths, users, host names, addresses and scenario IDs."""
    SECRET_BITS = ("/root/capstone/r1", "C:\\capdemo\\r3", "203.0.113.7", "10.0.0.2", "capdemo", "dc-host-01",
                   "20261102T080000Z-1a2b3c4d", "127.0.0.1", "/home/demo/input/source.bin")

    def test_os_labels_use_build_number(self):
        self.assertEqual(progress.os_label("windows", None, "22631"), "Windows 11")
        self.assertEqual(progress.os_label("windows", None, "19045"), "Windows 10")
        self.assertEqual(progress.os_label("windows", None, None), "Windows")
        self.assertEqual(progress.os_label("linux", "debian"), "Debian")
        self.assertEqual(progress.os_label("linux", "ubuntu"), "Ubuntu")
        self.assertEqual(progress.os_label("linux", None), "Linux")
        self.assertEqual(progress.os_label("linux", "bad id; rm"), "Linux")

    def test_present_screen_never_shows_paths_or_identities(self):
        out, err = FakeTTY(), FakeTTY()
        with tempfile.TemporaryDirectory() as root, mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            work = write_run_dir(root)
            display = progress.Progress("live", stream=err, interval=0.01, present=True)
            display.sensitive_values(["203.0.113.7", "capdemo", "dc-host-01", "C:\\capdemo\\r3", "/root/capstone/r1"])
            display.host_os("r1", "linux", "debian", None)
            display.host_os("r2", "linux", "ubuntu", None)
            display.host_os("r3", "windows", None, "22631")
            with display.stage("preflight"):
                display.host("r3", "ok", "created C:\\capdemo\\r3\\scenario-runs\\20261102T080000Z-1a2b3c4d")
                display.host("r1", "ok", "workdir /root/capstone/r1 on capdemo@dc-host-01 10.0.0.2")
                print("STOP r2 failed: dial http://203.0.113.7:29102/health from /home/demo/input/source.bin", file=sys.stderr)
            events = list(synthetic_run(total_chunks=64, rates={"r1": 64, "r2": 32, "r3": 32}, fail_lane="r3"))
            with display.stage("transfer"):
                with display.transfer_panel(work, LANES, AGENTS, dashboard=True):
                    with open(Path(work) / "events.jsonl", "w", encoding="utf-8") as log:
                        for _, event in events:
                            log.write(json.dumps(event) + "\n")
                    display._call("_ingest")
                    display._call("_draw")
            display.summary(work, LANES, AGENTS)
            display.close()
        self.assertEqual(display.errors, 0)
        screen = err.getvalue() + out.getvalue()
        for bit in self.SECRET_BITS + (str(root),):
            self.assertNotIn(bit, screen, bit)
        for label in ("r1 (Debian)", "r2 (Ubuntu)", "r3 (Windows 11)", "evidence saved"):
            self.assertIn(label, screen)
        self.assertNotIn("run directory", screen)

    def test_present_redact_patterns(self):
        text = progress.present_redact("ssh root@198.51.100.4 /opt/capstone-demo/r1/nats-server 127.0.0.1:8788 "
                                       "\\\\fs01\\share\\x 20261102T080000Z-1a2b3c4d MiB/s 9/9 /health", ["dc-host"])
        for bit in ("root@", "198.51.100.4", "/opt/capstone-demo", "127.0.0.1", "fs01", "20261102T080000Z"):
            self.assertNotIn(bit, text)
        for kept in ("MiB/s", "9/9", "/health"):
            self.assertIn(kept, text)


class SummaryColumnsTest(unittest.TestCase):
    """Round 2 item 3: LANE_SUMMARY rejected is the final-state count; hash rejections come from events."""

    def test_columns_and_values(self):
        built = replay(synthetic_run(total_chunks=128))
        report = {"source_sha256": "a" * 64, "lanes": {rid: {"status": "PASS", "sha256": "a" * 64, "elapsed_seconds": 9.0,
                  "lane_summary": {"status": "verified", "reason": "none", "rejected": "0", "requeues": "1" if rid == "r3" else "0"}}
                  for rid in LANES}}
        lines = progress.summary_lines(built, report, LANES, "/x")
        header = lines[1].split()
        self.assertIn("hash rejections", lines[1])
        self.assertIn("final rejected", lines[1])
        self.assertIn("requeues", lines[1])
        r3 = lines[4]
        self.assertTrue(r3.strip().startswith("r3"))
        cells = re.split(r"\s{2,}", r3.strip())
        self.assertEqual(cells[4:8], ["3", "0", "1", "match"])
        self.assertTrue(header)


class AgentAndEventsTest(unittest.TestCase):
    """Round 2 item 5: readable agent rows, live-only colors, an always-visible priority event area."""

    def test_agent_row_format(self):
        agent = {"id": "a4", "security": 0.23, "operational": 1.0, "status": "quarantined", "completed": 66, "rejected": 3}
        self.assertEqual(progress.agent_text(agent), "a4 S 0.23 O 1.00 quarantined 66 done 3 rejected")
        healthy = dict(agent, status="healthy", security=1.0, rejected=0)
        self.assertEqual(progress.agent_text(healthy), "a4 S 1.00 O 1.00 healthy 66 done")

    def test_colors_live_only(self):
        self.assertIn("\x1b[1;31mquarantined\x1b[0m", progress.colorize(" a4 S 0.23 O 1.00 quarantined 66 done"))
        self.assertIn("\x1b[33mdeprioritized\x1b[0m", progress.colorize("a2 deprioritized"))
        out = io.StringIO()
        display = progress.Progress("plain", stream=out, interval=0.01)
        display.note("a4 quarantined")
        display.close()
        self.assertNotRegex(out.getvalue(), ANSI)

    def test_critical_events_survive_noise_in_50_row_terminal(self):
        built = replay(synthetic_run(total_chunks=128, fail_lane="r3"))
        stamp = built.last_event
        for i in range(60):  # later, less important events must not push critical ones out
            built.feed({"timestamp": (stamp + dt.timedelta(seconds=i + 1)).isoformat(), "type": "timeout", "chunk_index": i,
                        "agent_id": "a2", "status": "requeued", "metrics": {"receiver_id": "r1"}})
        snap = built.snapshot(built.last_event)
        lines = progress.render_panel(snap, 120, 50, progress._Glyphs(True), 60, "transfer", "*")
        text = "\n".join(lines)
        self.assertIn(" recent events:", lines)
        for needle in ("hash_mismatch", "quarantined", "receiver_unreachable"):
            self.assertIn(needle, text.split(" recent events:")[1], needle)
        self.assertLessEqual(len(lines), 48)

    def test_recent_area_visible_before_any_event(self):
        snap = model().snapshot(T0)
        lines = progress.render_panel(snap, 100, 50, progress._Glyphs(True), 0, "transfer", "*")
        self.assertIn(" recent events:", lines)
        self.assertIn("  (none yet)", lines)

    def test_short_terminal_keeps_events_before_agents(self):
        snap = replay(synthetic_run(total_chunks=64, fail_lane="r3")).snapshot(T0 + dt.timedelta(seconds=60))
        lines = progress.render_panel(snap, 100, 9, progress._Glyphs(True), 60, "transfer", "*")
        self.assertIn(" recent events:", lines)
        self.assertLessEqual(len(lines), 7)


class PresentationFlowTest(unittest.TestCase):
    """Round 2 item 4: prepare once, transfer later; every original check still runs in the transfer."""

    def harness(self, base):
        (base / "nats-server").write_bytes(b"public-offline-NATS-not-executed")
        child_path = base / "child"
        child_path.mkdir(exist_ok=True)
        child = mock.Mock()
        child.work, child.hosts = child_path, []
        order = []
        for phase in ("push", "keygen", "prepare", "start_receivers", "run", "verify", "stop", "collect"):
            def action(phase=phase, **kwargs):
                order.append(phase)
                if phase == "push":
                    (child_path / "push-receipt.json").write_text("{}")
                    (child_path / "nats-server").write_bytes((base / "nats-server").read_bytes())
                if phase == "verify":
                    (child_path / "demo-report.json").write_text(json.dumps({"run": {"coordinator_returncode": 0, "fault_effective": None},
                        "lanes": {rid: {"status": "PASS"} for rid in demo.IDS}}))
                return 0
            getattr(child, phase).side_effect = action
        constructed = []

        def construct(args):
            child.args = args
            constructed.append(args)
            return child
        return child, order, constructed, construct

    def parent(self, base, scenario, prepared=False, source=None):
        parent = mock.Mock()
        parent.work, parent.hosts = base, []
        parent.args = argparse.Namespace(source=source, nats_server=str(base / "nats-server"), scenario=scenario,
                                         after_chunks=None, dashboard=False, prepared=prepared)
        parent.dashboard_is_following.return_value = False
        return parent

    def run_flow(self, base, parent, construct):
        with mock.patch.object(demo, "Demo", side_effect=construct), \
                mock.patch.object(demo, "private_dir", side_effect=Path), \
                mock.patch.object(demo, "create_scenario_directory", side_effect=lambda tool, host, name: {}), \
                mock.patch.object(demo.enrollment, "atomic_bytes", side_effect=lambda path, data: Path(path).write_bytes(data)), \
                mock.patch.object(demo.os, "O_NOFOLLOW", 0, create=True), \
                mock.patch.dict(os.environ, {}, clear=True), contextlib.redirect_stdout(io.StringIO()) as output:
            return demo.run_scenario(parent), output.getvalue()

    def test_prepare_then_malicious_transfer(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            child, order, constructed, construct = self.harness(base)
            code, _ = self.run_flow(base, self.parent(base, "prepare"), construct)
            self.assertEqual(code, 0)
            self.assertEqual(order, ["push", "keygen", "prepare", "start_receivers"])
            child.stop.assert_not_called()
            records = base / "scenario-records"
            pointer = json.loads((records / demo.PREPARED_POINTER).read_text())
            name = pointer["scenario_id"]
            self.assertTrue(json.loads((records / (name + ".prepare.receipt.json")).read_text())["prepared"])
            (records / (name + ".hosts.json")).write_text('{"hosts": []}')
            order.clear()
            code, output = self.run_flow(base, self.parent(base, "malicious", prepared=True), construct)
            self.assertEqual(code, 0)
            self.assertEqual(order, ["run", "verify", "stop", "collect"])
            self.assertTrue(constructed[-1].malicious_agent)
            self.assertEqual(constructed[-1].hosts, str(records / (name + ".hosts.json")))
            self.assertFalse((records / demo.PREPARED_POINTER).exists())
            final = json.loads((records / (name + ".receipt.json")).read_text())
            self.assertTrue(final["expected_outcome"])
            self.assertEqual([p["name"] for p in final["phases"] if isinstance(p, dict)],
                             ["push", "keygen", "prepare", "start_receivers", "run", "verify", "stop", "collect"])
            self.assertIn("scenario fault_effective=null", output)
            # Single use: a second transfer without a new prepare is refused.
            with self.assertRaisesRegex(demo.DemoError, "no prepared scenario"):
                self.run_flow(base, self.parent(base, "normal", prepared=True), construct)

    def test_prepared_transfer_refuses_source_and_tampered_pointer(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            child, order, constructed, construct = self.harness(base)
            with self.assertRaisesRegex(demo.DemoError, "omit --source"):
                self.run_flow(base, self.parent(base, "normal", prepared=True, source=str(base / "nats-server")), construct)
            records = base / "scenario-records"
            records.mkdir()
            (records / demo.PREPARED_POINTER).write_text(json.dumps({"schema": "capstone-scenario-prepared-v1", "scenario_id": "../x"}))
            with self.assertRaisesRegex(demo.DemoError, "invalid prepared-scenario pointer"):
                self.run_flow(base, self.parent(base, "normal", prepared=True), construct)
            self.assertEqual(order, [])

    def test_new_scenario_discards_pending_prepared_scene(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            child, order, constructed, construct = self.harness(base)
            self.assertEqual(self.run_flow(base, self.parent(base, "prepare"), construct)[0], 0)
            records = base / "scenario-records"
            name = json.loads((records / demo.PREPARED_POINTER).read_text())["scenario_id"]
            (records / (name + ".hosts.json")).write_text('{"hosts": []}')
            order.clear()
            self.assertEqual(self.run_flow(base, self.parent(base, "discard"), construct)[0], 0)
            self.assertEqual(order, ["stop", "collect"])
            self.assertTrue((records / (name + ".discard.receipt.json")).exists())
            self.assertFalse((records / demo.PREPARED_POINTER).exists())

    def test_cli_option_validation(self):
        base = ["--hosts", "h", "--known-hosts", "k", "--identity-public", "i.pub", "--dist", "d"]
        parsed = demo.parser().parse_args(base + ["--present", "scenario", "prepare", "--nats-server", "n"])
        self.assertTrue(parsed.present and parsed.scenario == "prepare")
        parsed = demo.parser().parse_args(base + ["scenario", "kill-r3", "--prepared", "--after-chunks", "4", "--nats-server", "n"])
        self.assertTrue(parsed.prepared)
        for argv in (base + ["--present", "--progress", "off", "check"],
                     base + ["scenario", "prepare", "--prepared", "--nats-server", "n"],
                     base + ["scenario", "discard", "--after-chunks", "3", "--nats-server", "n"]):
            with self.subTest(argv=argv[-4:]), mock.patch.object(demo.sys, "platform", "linux"), \
                    mock.patch.object(demo.os, "umask"), mock.patch("sys.stderr", io.StringIO()) as err, \
                    mock.patch.object(demo, "Demo", side_effect=AssertionError("validation must run first")):
                self.assertEqual(demo.main(argv), 20)
                self.assertIn("STOP", err.getvalue())

    def test_readonly_probes_report_os_details_additively(self):
        self.assertIn("'distro':distro", demo.READONLY_LINUX)
        self.assertIn("/etc/os-release", demo.READONLY_LINUX)
        self.assertIn("build=$build", demo.READONLY_WINDOWS)
        self.assertIn("product_name=$product", demo.READONLY_WINDOWS)
        calls = []
        saved = demo.PROGRESS
        demo.PROGRESS = mock.Mock(host_os=lambda *a: calls.append(a))
        try:
            tool = object.__new__(demo.Demo)
            tool.transport = mock.Mock()
            tool.transport.execute_result.return_value = (0, json.dumps({"ok": True, "os": "windows", "product_name": "Windows 10 Pro",
                                                                         "build": "22631"}), "")
            host = mock.Mock(id="r3", os="windows", workdir="C:\\w\\x\\y")
            self.assertEqual(tool.read_only(host)["product_name"], "Windows 10 Pro")
        finally:
            demo.PROGRESS = saved
        self.assertEqual(calls, [("r3", "windows", None, "22631")])


if __name__ == "__main__":
    unittest.main(verbosity=2)
