"""Unit tests of the S2 descriptive supplement on synthetic attempt directories
(formats as written by the S2 orchestration and the Coordinator; no formal data).
Run from analysis/: python -m unittest discover -s descriptive/tests -t ."""
import csv
import hashlib
import json
import re
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent.parent))
import s2_descriptive as D  # noqa: E402

T0 = datetime(2026, 11, 9, 10, 0, 0, tzinfo=timezone.utc)
# An RFC 5737 documentation address placed in the inputs; the outputs must not contain it.
DOC_ADDRESS = ".".join(["203", "0", "113", "5"])
B1, B2, BD2 = "fl2sg20261109T100000aaaaaaa1", "fl2sg20261109T110000bbbbbbb2", "fl2sg20261109T12265593927fc5"


def ts(seconds):
    return (T0 + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def wj(path, data):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data), encoding="utf-8")


def snap(usage, mono, high=0):
    return {"utc": ts(mono), "monotonic": float(mono), "cpu_stat": {"usage_usec": usage, "nr_throttled": 0, "throttled_usec": 0},
            "memory_events": {"low": 0, "high": high, "max": 0, "oom": 0, "oom_kill": 0}, "host_oom_kill": 0, "mem_available_kib": 1}


def ev(t, kind, agent="", chunk=0, attempt=1, status="", reason="", **metrics):
    e = {"timestamp": ts(t), "type": kind}
    if agent:
        e["agent_id"] = agent
    if chunk:
        e["chunk_index"] = chunk        # omitempty: chunk 0 has no field
    if attempt:
        e["attempt"] = attempt
    if status:
        e["status"] = status
    if reason:
        e["reason"] = reason
    if metrics:
        e["metrics"] = metrics
    return e


AGENTS_ATTACK = [["attack-agent", "persistently_malicious", ["-metadata-tamper-rate", "1.0"]],
                 ["normal-agent", "honest", []], ["healthy-extra-2", "honest", []], ["healthy-extra-3", "honest", []]]


def make_run(root, run_id, planned, batch, cid, mode, scenario, outcome="PASS", effective=None, eligible=True,
             validation="VERIFIED", events=None, agents=AGENTS_ATTACK, kind="s2", counters=True, extra=None):
    d = root / run_id
    d.mkdir(parents=True)
    wj(d / "request.json", {"schema": "dc-single-request-v1", "kind": kind, "run_id": run_id, "planned_run_id": planned,
                            "sg_batch_id": batch, "fixture": {"note": "endpoint " + DOC_ADDRESS + ":9000"},
                            "row": {"condition_id": cid, "mode": mode, "scenario": scenario, "file_mib": 64, "chunk_kib": 256},
                            "s2": {"agents": agents}})
    wj(d / "run.json", {"outcome": outcome})
    wj(d / "orchestration.json", {"effective_outcome": effective or outcome, "analysis_eligible": eligible,
                                  "batch_validation": validation})
    if counters:
        for role, (u0, u1) in {"nats": (100, 2_100_000), "receiver": (0, 5_000_000)}.items():
            wj(d / f"counters-start-{role}.json", snap(u0, 10))
            wj(d / f"counters-end-{role}.json", snap(u1, 40))
        for i in range(len(agents)):
            wj(d / f"counters-start-a{i}.json", snap(1000, 10))
            wj(d / f"counters-end-a{i}.json", snap(1000 + 1_500_000 * (i + 1), 40, high=i))
        wj(d / "counters-start-coordinator.json", snap(0, 11))
    guard = [{"role": "slice", "sample": snap(0, 10 + 2 * i)} for i in range(5)]
    guard += [{"role": "coordinator", "sample": snap(700_000, 18)}, {"role": "coordinator", "sample": snap(900_000, 20)}]
    (d / "dc-guard.jsonl").write_text("".join(json.dumps(g) + "\n" for g in guard))
    (d / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in (events or [ev(1, "session_lifecycle")])))
    (d / "coordinator.log").write_text("2026/11/09 10:00:01 progress\n")
    for name, text in (extra or {}).items():
        (d / name).write_text(text)
    return d


def attack_events():
    """X21-like run: attack-agent tampers; two security failures (chunk 0 without
    chunk_index, chunk 1), quarantine after the second; chunk 0 retried twice
    (second retry by another honest agent), chunk 1 completed by another agent,
    chunk 2 timeout then completed by the same agent, chunk 3 write_failed then
    completed by another agent, chunk 4 failed and never completed."""
    E = [ev(0, "session_lifecycle", reason="coordinator_started")]
    E += [ev(1.0, "assignment", "attack-agent", chunk=0), ev(1.1, "assignment", "attack-agent", chunk=1)]
    E += [ev(2.0, "result", "attack-agent", chunk=0, status="rejected", reason="metadata_mismatch")]
    E += [ev(2.5, "assignment", "normal-agent", chunk=0, attempt=2)]
    E += [ev(3.0, "result", "attack-agent", chunk=1, status="rejected", reason="metadata_mismatch")]
    E += [ev(3.0, "quarantine", "attack-agent", chunk=1, status="quarantined", reason="metadata_mismatch", penalty=8)]
    E += [ev(3.2, "result", "normal-agent", chunk=0, attempt=2, status="failed")]
    E += [ev(3.5, "assignment", "healthy-extra-2", chunk=0, attempt=3), ev(3.6, "assignment", "normal-agent", chunk=1, attempt=2)]
    E += [ev(4.0, "result", "healthy-extra-2", chunk=0, attempt=3, status="completed"),
          ev(4.1, "result", "normal-agent", chunk=1, attempt=2, status="completed")]
    E += [ev(4.2, "assignment", "healthy-extra-3", chunk=2), ev(6.3, "timeout", "healthy-extra-3", chunk=2, status="requeued", reason="lease_timeout"),
          ev(6.4, "assignment", "healthy-extra-3", chunk=2, attempt=2), ev(7.0, "result", "healthy-extra-3", chunk=2, attempt=2, status="completed")]
    E += [ev(4.3, "assignment", "normal-agent", chunk=3), ev(4.9, "result", "normal-agent", chunk=3, status="rejected", reason="write_failed"),
          ev(5.0, "assignment", "healthy-extra-2", chunk=3, attempt=2), ev(5.5, "result", "healthy-extra-2", chunk=3, attempt=2, status="completed")]
    E += [ev(5.1, "assignment", "healthy-extra-3", chunk=4), ev(5.6, "result", "healthy-extra-3", chunk=4, status="failed"),
          ev(5.7, "assignment", "healthy-extra-3", chunk=4, attempt=2)]
    E += [ev(8.0, "assignment", "normal-agent", chunk=5), ev(8.1, "assignment", "attack-agent", chunk=6)]
    E += [ev(9.0, "final", status="verified", receiver_crypto_timing_complete=True, receiver_chunk_hash_nanoseconds=128_000_000,
             receiver_chunk_auth_nanoseconds=6_400_000, receiver_final_hash_nanoseconds=110_000_000)]
    return E


class DescriptiveTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.att = self.tmp / "attempts"
        self.ret = self.tmp / "sg-return"
        att = self.att
        att.mkdir()
        make_run(att, "S2-X21-a-r1", "S2-X21-a-r1", B1, "X21", "dual-trust-adaptive", "metadata-tamper-offset",
                 events=attack_events(),
                 extra={"fault-attack-agent.jsonl": json.dumps({"ts": ts(0.5), "agent_id": "attack-agent", "kind": "metadata_tamper",
                                                                 "field": "offset", "session_id": "s", "chunk": 0, "attempt": 1}) + "\n"})
        rr = [ev(0, "session_lifecycle"), ev(1, "assignment", "attack-agent", chunk=1),
              ev(2, "result", "attack-agent", chunk=1, status="ignored", reason="invalid receiver receipt"),
              ev(2.5, "assignment", "normal-agent", chunk=1, attempt=2), ev(3, "result", "normal-agent", chunk=1, attempt=2, status="completed"),
              ev(4, "result", "normal-agent", chunk=1, attempt=2, status="ignored", reason="stale result")]
        make_run(att, "S2-X02-b-r1", "S2-X02-b-r1", B1, "X02", "static-round-robin", "persistent-malicious", outcome="FAIL", events=rr)
        sched = [ev(0, "session_lifecycle"), ev(1, "result", "attack-agent", chunk=2, status="rejected", reason="hash_mismatch")]
        make_run(att, "S2-X28-c-r1", "S2-X28-c-r1", B1, "X28", "cp1-fixed", "replay", events=sched,
                 extra={"coordinator.log": "2026/11/09 10:00:05 QUARANTINE agent=attack-agent reason=scheduler_update penalty=4\n"})
        honest_q = [ev(0, "session_lifecycle"), ev(1, "quarantine", "normal-agent", status="quarantined")]
        make_run(att, "S2-K06-d-r1", "S2-K06-d-r1", B1, "K06", "dual-trust-adaptive-repeat3", "persistent-malicious",
                 events=honest_q, counters=False)
        # counter anomalies: wrap and time reversal
        w = make_run(att, "S2-K02-e-r1", "S2-K02-e-r1", B1, "K02", "dual-trust-adaptive", "shared-network-fault-with-malicious-control")
        wj(w / "counters-end-nats.json", snap(50, 40))
        wj(w / "counters-end-receiver.json", snap(9_000_000, 5))
        (w / "counters-end-a3.json").unlink()
        # row 332 pattern: raw INCOMPLETE, then retry1 in the unverifiable batch, then retry2 selected
        make_run(att, "S2-X19-f-r2", "S2-X19-f-r2", B1, "X19", "dual-trust-adaptive", "stale-bundle", outcome="INCOMPLETE", eligible=False)
        make_run(att, "S2-X19-f-r2-retry1", "S2-X19-f-r2", BD2, "X19", "dual-trust-adaptive", "stale-bundle",
                 outcome="PASS", effective="INCOMPLETE", eligible=False, validation="SG_BATCH_UNVERIFIABLE_SEALED")
        make_run(att, "S2-X19-f-r2-retry2", "S2-X19-f-r2", B1, "X19", "dual-trust-adaptive", "stale-bundle")
        # selected but its batch is not export-permitted
        make_run(att, "S2-K11-g-r1", "S2-K11-g-r1", B2, "K11", "dual-trust-adaptive-repeat3", "metadata-tamper-offset")
        make_run(att, "S2-PILOT-g03-G03-r1", "S2-PILOT-g03-G03-r1", B1, "G03", "dual-trust-adaptive", "persistent-malicious", kind="s2-pilot")
        sel = ["S2-X21-a-r1", "S2-X02-b-r1", "S2-X28-c-r1", "S2-K06-d-r1", "S2-K02-e-r1", "S2-X19-f-r2-retry2", "S2-K11-g-r1"]
        planned = {(r if "retry" not in r else "S2-X19-f-r2"): {"attempts": [], "selected_attempt": r} for r in sel}
        planned["S2-PILOT-g03-G03-r1"] = {"attempts": [], "selected_attempt": "S2-PILOT-g03-G03-r1"}
        wj(att / "attempt-map.json", {"schema": "formal-attempt-map-v1", "planned": planned})
        b1_runs = [r for r in sel if r != "S2-K11-g-r1"]
        wj(att / f"batch-map-{B1}.json", {"status": "VERIFIED", "export_permitted": True,
                                          "runs": [{"run_id": r, "validation": "VERIFIED", "analysis_eligible": True} for r in b1_runs]})
        wj(att / f"batch-map-{B2}.json", {"status": "PENDING", "export_permitted": False,
                                          "runs": [{"run_id": "S2-K11-g-r1", "validation": "PENDING", "analysis_eligible": False}]})
        wj(att / f"batch-map-{BD2}.json", {"status": "SG_BATCH_UNVERIFIABLE_SEALED", "export_permitted": False, "runs": []})
        for name, bid, ok in (("s2f-x1", B1, True), ("s2f-x2", B2, True), ("s2f-d2", BD2, False)):
            d = self.ret / name
            wj(d / "batch-start.json", {"batch_id": bid, "utc": ts(0)})
            wj(d / "batch-end.json", {"batch_id": bid, "ended_utc": ts(3600)})
            wj(d / "sender-counters-start.json", snap(0, 0))
            if ok:
                wj(d / "sender-counters-end.json", snap(42_000_000, 3600))
        self.snaps = self.tmp / "snaps"
        self.snaps.mkdir()
        (self.snaps / f"snap-{B1}-start.txt").write_text(
            "time=2026-11-09T10:00:00Z\nenp1s0 rx_bytes=1000 tx_bytes=2000\nwg0 rx 10\nsing-box CPUUsageNSec=5000000000 MemoryCurrent=1000 NRestarts=0\n"
            "free text that is not a pair\n")
        (self.snaps / f"snap-{B1}-end.txt").write_text(
            "time 2026-11-09T11:00:00Z\nenp1s0 rx_bytes=1500 tx_bytes=1900\nwg0 rx 30\nwg-de2.rx_bytes=7\nsing-box CPUUsageNSec=6000000000 MemoryCurrent=900 NRestarts=0\n")
        self.cfg = self.tmp / "hyp.json"
        wj(self.cfg, {"s2_conditions": {c: {"expected_runs": n} for c, n in
                                        {"X21": 5, "X02": 5, "X28": 5, "K06": 20, "K02": 20, "X19": 5, "K11": 20, "X32": 0}.items()}})
        self.out = self.tmp / "out"
        self.before = self.digest(self.tmp / "attempts") + self.digest(self.ret)
        rc = D.main(["--attempts", str(self.att), "--sg-return", str(self.ret), "--out", str(self.out), "--config", str(self.cfg),
                     "--sg-snapshot-dir", str(self.snaps)])
        self.assertEqual(rc, 0)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    @staticmethod
    def digest(root):
        return [(p.relative_to(root).as_posix(), hashlib.sha256(p.read_bytes()).hexdigest()) for p in sorted(root.rglob("*")) if p.is_file()]

    def table(self, name):
        with open(self.out / name, encoding="utf-8", newline="") as f:
            return list(csv.DictReader(f))

    def test_inputs_are_never_written(self):
        self.assertEqual(self.digest(self.tmp / "attempts") + self.digest(self.ret), self.before)

    def test_existing_output_directory_is_refused(self):
        rc = D.main(["--attempts", str(self.att), "--sg-return", str(self.ret), "--out", str(self.out), "--config", str(self.cfg)])
        self.assertEqual(rc, 2)

    def test_selection_uses_attempt_map_and_excludes_with_reasons(self):
        s = json.loads((self.out / "SUMMARY.json").read_text())
        self.assertEqual(s["included_attempts"], 6)
        ex = {r["run_id"]: r["reason"] for r in self.table("excluded_attempts.csv")}
        self.assertEqual(ex, {"S2-X19-f-r2": "not_selected", "S2-X19-f-r2-retry1": "sg_batch_unverifiable_sealed",
                              "S2-K11-g-r1": "batch_not_export_permitted", "S2-PILOT-g03-G03-r1": "pilot"})
        ex_rows = {r["run_id"]: r for r in self.table("excluded_attempts.csv")}
        self.assertEqual((ex_rows["S2-X19-f-r2-retry1"]["raw_outcome"], ex_rows["S2-X19-f-r2-retry1"]["effective_outcome"]), ("PASS", "INCOMPLETE"))
        inc = {r["condition_id"]: r for r in self.table("included_per_condition.csv")}
        self.assertEqual((inc["X19"]["included"], inc["X19"]["expected_runs"]), ("1", "5"))
        self.assertEqual(inc["K11"]["included"], "0")
        self.assertEqual(inc["X32"]["expected_runs"], "0")
        self.assertNotIn("S2-PILOT", (self.out / "resource_per_run_role.csv").read_text())

    def test_fail_runs_are_included(self):
        runs = {r["run_id"] for r in self.table("resource_per_run_role.csv")}
        self.assertIn("S2-X02-b-r1", runs)

    def test_cpu_seconds_and_flags_never_negative(self):
        rows = self.table("resource_per_run_role.csv")
        x21 = {r["role"]: r for r in rows if r["run_id"] == "S2-X21-a-r1"}
        self.assertAlmostEqual(float(x21["nats"]["cpu_seconds"]), 2.0999)
        self.assertAlmostEqual(float(x21["a0"]["cpu_seconds"]), 1.5)
        self.assertEqual((x21["a0"]["component"], x21["a0"]["ground_truth"], x21["a0"]["role_class"]),
                         ("attack-agent", "persistently_malicious", "agent:attack-agent"))
        self.assertEqual(x21["a1"]["role_class"], "agent:honest")
        self.assertEqual(x21["a2"]["memory_events_high_delta"], "2")
        self.assertEqual((x21["coordinator"]["flag"], x21["coordinator"]["role_class"]), ("short_lived_no_end_counter", "coordinator"))
        self.assertEqual(x21["coordinator"]["cpu_seconds"], "")
        k02 = {r["role"]: r for r in rows if r["run_id"] == "S2-K02-e-r1"}
        self.assertEqual((k02["nats"]["flag"], k02["nats"]["cpu_seconds"]), ("counter_reset_or_wrap", ""))
        self.assertEqual((k02["receiver"]["flag"], k02["receiver"]["cpu_seconds"]), ("time_reversed", ""))
        self.assertEqual(k02["a3"]["flag"], "missing_counters")
        k06 = {r["role"]: r for r in rows if r["run_id"] == "S2-K06-d-r1"}
        self.assertEqual(k06["nats"]["flag"], "missing_counters")
        self.assertTrue(all(r["cpu_seconds"] == "" or float(r["cpu_seconds"]) >= 0 for r in rows))
        summ = [r for r in self.table("resource_summary.csv") if r["condition_id"] == "K02" and r["role_class"] == "nats"]
        self.assertEqual((summ[0]["n"], summ[0]["missing"]), ("0", "1"))

    def test_coordinator_lower_bound_and_guard_interval(self):
        notes = {r["run_id"]: r for r in self.table("resource_run_notes.csv")}
        self.assertAlmostEqual(float(notes["S2-X21-a-r1"]["coordinator_cpu_lower_bound_s"]), 0.9)
        self.assertAlmostEqual(float(notes["S2-X21-a-r1"]["dc_guard_slice_interval_median_s"]), 2.0)
        self.assertEqual(notes["S2-K06-d-r1"]["coordinator_cpu_lower_bound_s"], "")

    def test_isolation_latency_and_statuses(self):
        rows = {(r["run_id"], r["agent_id"]): r for r in self.table("isolation_per_agent.csv")}
        a = rows[("S2-X21-a-r1", "attack-agent")]
        self.assertEqual(a["status"], "isolated")
        self.assertAlmostEqual(float(a["latency_s"]), 1.0)            # 3.0 - 2.0 (first failure on chunk 0 without chunk_index)
        self.assertEqual(a["security_failures_before_quarantine"], "2")
        self.assertAlmostEqual(float(a["aux_latency_from_injection_s"]), 2.5)
        self.assertEqual(a["assignments_to_agent_after"], "1")
        self.assertEqual(a["assignments_after"], "10")
        self.assertAlmostEqual(float(a["equal_share_avoided_assignments"]), 10 / 4 - 1)
        self.assertAlmostEqual(float(a["pre_isolation_mean_failed_assignment_s"]), (1.0 + 1.9) / 2)
        self.assertEqual(rows[("S2-X02-b-r1", "attack-agent")]["status"], "security_failures_not_isolated")
        self.assertEqual(rows[("S2-X02-b-r1", "attack-agent")]["security_failures"], "1")   # ignored + invalid receipt
        self.assertEqual(rows[("S2-X28-c-r1", "attack-agent")]["status"], "isolated_without_event")
        self.assertEqual(rows[("S2-K06-d-r1", "normal-agent")]["status"], "honest_agent_quarantined")
        self.assertEqual(rows[("S2-K06-d-r1", "attack-agent")]["status"], "no_security_failure")
        counts = {(r["condition_id"], r["status"]): r["count"] for r in self.table("isolation_status_counts.csv")}
        self.assertEqual(counts[("X21", "isolated")], "1")

    def test_reassignment_counts(self):
        r = {x["run_id"]: x for x in self.table("reassignment_per_run.csv")}["S2-X21-a-r1"]
        # security: chunk 0 (retried twice, completed by healthy-extra-2) and chunk 1 (completed by normal-agent)
        self.assertEqual((r["security_reassigned"], r["security_other_agent"]), ("2", "2"))
        # transport/timeout: chunk 2 completed by the same agent, chunk 4 never completed
        self.assertEqual((r["transport_or_timeout_reassigned"], r["transport_or_timeout_same_agent"],
                          r["transport_or_timeout_never_completed"]), ("2", "1", "1"))
        self.assertEqual((r["write_failed_reassigned"], r["write_failed_other_agent"]), ("1", "1"))
        s = {x["condition_id"]: x for x in self.table("reassignment_summary.csv")}["X21"]
        self.assertEqual((s["denominator_excl_write_failed"], s["numerator_other_agent"]), ("4", "2"))
        self.assertAlmostEqual(float(s["rate"]), 0.5)
        rr = {x["run_id"]: x for x in self.table("reassignment_per_run.csv")}["S2-X02-b-r1"]
        self.assertEqual((rr["security_reassigned"], rr["security_other_agent"]), ("1", "1"))

    def test_verification_cost(self):
        c = {x["run_id"]: x for x in self.table("verification_cost_per_run.csv")}
        self.assertEqual(c["S2-X21-a-r1"]["status"], "ok")
        self.assertAlmostEqual(float(c["S2-X21-a-r1"]["chunk_hash_s"]), 0.128)
        self.assertAlmostEqual(float(c["S2-X21-a-r1"]["chunk_hash_us_per_file_chunk"]), 128_000 / 256)
        self.assertEqual(c["S2-X02-b-r1"]["status"], "no_final_event")
        s = json.loads((self.out / "SUMMARY.json").read_text())
        self.assertEqual(s["missing"]["verification_cost"], 5)

    def test_sender_per_batch_and_background_snapshots(self):
        sender = {r["batch_id"]: r for r in self.table("sg_sender_per_batch.csv")}
        self.assertEqual(set(sender), {B1})
        self.assertAlmostEqual(float(sender[B1]["sender_cpu_seconds"]), 42.0)
        self.assertEqual(sender[B1]["runs_included"], "6")
        self.assertAlmostEqual(float(sender[B1]["batch_seconds"]), 3600.0)
        skipped = {r["batch_id"] for r in self.table("sg_sender_batches_not_reported.csv")}
        self.assertEqual(skipped, {B2, BD2})
        bg = {r["batch_id"]: r for r in self.table("sg_background_per_batch.csv")}[B1]
        self.assertEqual(bg["enp1s0.rx_bytes_delta"], "500")
        self.assertEqual(bg["enp1s0.tx_bytes_delta"], "")              # decreased: flagged, no negative
        self.assertIn("enp1s0.tx_bytes decreased", bg["status"])
        self.assertEqual(bg["wg0.rx_bytes_delta"], "20")
        self.assertEqual(bg["sing-box.CPUUsageNSec_delta"], "1000000000")
        self.assertEqual((bg["sing-box.MemoryCurrent_start"], bg["sing-box.MemoryCurrent_end"]), ("1000", "900"))
        self.assertEqual(bg["unrecognised_lines"], "1")

    def test_snapshot_directory_missing_is_reported(self):
        out2 = self.tmp / "out2"
        D.main(["--attempts", str(self.att), "--sg-return", str(self.ret), "--out", str(out2), "--config", str(self.cfg)])
        with open(out2 / "sg_background_per_batch.csv", encoding="utf-8") as f:
            self.assertIn("no snapshot directory given", f.read())

    def test_no_address_and_banner_in_outputs(self):
        text = "".join(p.read_text(encoding="utf-8") for p in self.out.iterdir())
        self.assertIsNone(re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text))
        self.assertIn("not pre-registered", (self.out / "README.txt").read_text())
        self.assertIn("not pre-registered", json.loads((self.out / "SUMMARY.json").read_text())["banner"])


class HelperTest(unittest.TestCase):
    def test_summarize(self):
        self.assertEqual(D.summarize([]), {"n": 0, "median": None, "q1": None, "q3": None, "min": None, "max": None})
        self.assertEqual(D.summarize([None, 3])["n"], 1)
        self.assertIsNone(D.summarize([3])["q1"])
        s = D.summarize([1, 2, 3, 4, 5])
        self.assertEqual((s["median"], s["q1"], s["q3"], s["min"], s["max"]), (3, 2, 4, 1, 5))

    def test_parse_snapshot_grammar(self):
        values, unknown = D.parse_snapshot("enp1s0: rx_bytes=5 tx_bytes=6\nwg0.tx_bytes 9\nsing-box NRestarts=1\nnonsense\nutc 2026\n")
        self.assertEqual(values["enp1s0.rx_bytes"], 5)
        self.assertEqual(values["sing-box.NRestarts"], 1)
        self.assertEqual(unknown, ["nonsense"])
        self.assertEqual(values["wg0.tx_bytes"], 9)   # a two-token line with a dotted scope key


if __name__ == "__main__":
    unittest.main()
