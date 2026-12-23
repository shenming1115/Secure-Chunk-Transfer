"""Tests of the read-only netem supplement diagnosis on synthetic run
directories. Run from analysis/:
    python -m unittest discover -s supplement/tests -t . -v"""
import csv
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent.parent))
import test_s2_supplement_analysis as T  # noqa: E402  synthetic fixture of the analysis tests
import s2_supplement_analysis as X  # noqa: E402
import s2_supplement_diagnosis as G  # noqa: E402

ts = T.ts
CH = 262144


def ev(t, kind, agent="", chunk=None, attempt=None, status="", reason="", **extra):
    e = {"timestamp": ts(t), "type": kind}
    if agent:
        e["agent_id"] = agent
    if chunk is not None:
        e["chunk_index"] = chunk
    if attempt is not None:
        e["attempt"] = attempt
    if status:
        e["status"] = status
    if reason:
        e["reason"] = reason
    e.update(extra)
    return e


def assign(t, agent, chunk, attempt, state="healthy", reason="healthy_registered", remaining=0):
    return ev(t, "assignment", agent, chunk, attempt, reason=reason, bytes=CH,
              metrics={"decision": {"agent_id": agent, "state": state, "probation_remaining": remaining}})


def rich_events(completion=66.0):
    """One of every case: security rejection, agent-reported failure (completed
    by the same agent), lease timeout, write_failed, probation assignment and
    re-quarantine after the 30 s quarantine."""
    A, N1, N2, N3 = "attack-agent", "normal-1", "normal-2", "normal-3"
    E = [ev(0, "session_lifecycle", status="active", reason="coordinator_started"),
         assign(1.0, A, 0, 1), assign(1.1, N1, 1, 1), assign(1.2, N2, 2, 1), assign(1.3, N3, 3, 1), assign(1.4, N1, 4, 1),
         ev(1.5, "result", A, 0, 1, "rejected", "hash_mismatch"),
         ev(1.55, "agent_state_transition", A, 0, 1, "quarantined", "adaptive_security_evidence_threshold",
            metrics={"from": "healthy", "to": "quarantined"}),
         ev(1.56, "quarantine", A, 0, 1, "quarantined", "hash_mismatch", metrics={"penalty": 6, "until": ts(31.56)}),
         assign(2.0, N2, 0, 2, reason="healthy_registered_avoiding_prior_failure"),
         ev(2.5, "result", N2, 0, 2, "completed"),
         ev(2.6, "result", N1, 1, 1, "completed"),
         ev(2.7, "result", N1, 4, 1, "rejected", "write_failed"),
         assign(2.8, N3, 4, 2),
         ev(3.0, "result", N2, 2, 1, "failed"),
         assign(3.1, N2, 2, 2, reason="fallback_no_healthy_agent"),
         ev(3.2, "result", N3, 4, 2, "completed"),
         ev(3.5, "result", N2, 2, 2, "completed"),
         ev(12.0, "timeout", N3, 3, 1, "requeued", "lease_timeout"),
         assign(12.1, N1, 3, 2, reason="healthy_registered_avoiding_prior_failure"),
         ev(12.5, "result", N1, 3, 2, "completed"),
         assign(32.0, A, 5, 1, state="probation", remaining=2),
         ev(32.5, "result", A, 5, 1, "rejected", "hash_mismatch"),
         ev(32.55, "agent_state_transition", A, 5, 1, "quarantined", "security_failure_during_probation:hash_mismatch",
            metrics={"from": "probation", "to": "quarantined"}),
         ev(32.56, "quarantine", A, 5, 1, "quarantined", "hash_mismatch", metrics={"penalty": 6, "until": ts(62.56)}),
         assign(33.0, N1, 5, 2, reason="healthy_registered_avoiding_prior_failure"),
         ev(33.5, "result", N1, 5, 2, "completed"),
         ev(1.0 + completion, "final", status="verified", bytes=64 << 20,
            metrics={"receiver_crypto_timing_complete": True, "receiver_chunk_hash_nanoseconds": 170_000_000,
                     "receiver_chunk_auth_nanoseconds": 20_000_000, "receiver_final_hash_nanoseconds": 90_000_000})]
    return E


def write_events(d, events):
    (d / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")


class Base(unittest.TestCase):
    def setUp(self):
        self.saved = X.PLAN_SHA256
        self._tmp = tempfile.TemporaryDirectory()
        self.f = T.Fixture(self._tmp.name)
        self.x34 = [r["run_id"] for r in self.f.netem_rows if r["condition_id"] == "X34"]
        for rid in self.x34:
            d = self.f.sup / rid
            write_events(d, rich_events())
            (d / "agent-normal-2.log").write_text(
                "2026/11/10 08:30:01 agent=normal-2 processing chunk=2 attempt=1\n"
                "2026/11/10 08:30:03 agent=normal-2 chunk=2 result=failed receiver= reason= error=fetch chunk: context deadline exceeded duration_ms=1900\n"
                "2026/11/10 08:30:04 agent=normal-2 chunk=2 result=completed receiver=accepted reason= error= duration_ms=300\n",
                encoding="utf-8")
        self.out = self.f.tmp / "diag"

    def tearDown(self):
        X.PLAN_SHA256 = self.saved
        self._tmp.cleanup()

    def run_diag(self, **over):
        over.setdefault("--out", self.out)
        err, out = io.StringIO(), io.StringIO()
        with redirect_stderr(err), redirect_stdout(out):
            code = G.main(self.f.argv(**over))
        return code, err.getvalue() + out.getvalue()

    def rows(self, name):
        with open(self.out / name, encoding="utf-8") as fh:
            return list(csv.DictReader(fh))


class Diagnoses(Base):
    def test_outputs_and_sums(self):
        code, msg = self.run_diag()
        self.assertEqual(code, 0, msg)
        names = {p.name for p in self.out.iterdir()}
        self.assertEqual(names, {"retransmission_per_assignment.csv", "retransmission_causes_per_run.csv", "result_status_per_run.csv",
                                 "malicious_timeline.csv", "reassignment_chunks.csv", "metric_explanation_per_run.csv",
                                 "metric_explanation_by_condition.csv", "code_references.csv", "DIAGNOSIS.md", "SUMMARY.json",
                                 "SHA256SUMS"})
        for line in (self.out / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ")
            self.assertEqual(T.sha(self.out / name), digest)
        s = T.rj(self.out / "SUMMARY.json")
        self.assertEqual(s["runs"], {"X32": 5, "X33": 5, "X34": 5, "B01": 5})
        self.assertEqual(s["third_party_modules_loaded"], [])

    def test_retransmission_causes(self):
        self.assertEqual(self.run_diag()[0], 0)
        rid = self.x34[0]
        per = {r["category"]: r for r in self.rows("retransmission_causes_per_run.csv") if r["run_id"] == rid}
        self.assertEqual({k: int(per[k]["count"]) for k in ("receiver_rejected_security", "agent_reported_failure", "lease_timeout",
                                                             "receiver_write_failed", "coordinator_invalid_receipt", "unexplained",
                                                             "probation_assignments_all_attempts", "probation_assignments_retries",
                                                             "scheduler_initiated_reassignment")},
                         {"receiver_rejected_security": 2, "agent_reported_failure": 1, "lease_timeout": 1, "receiver_write_failed": 1,
                          "coordinator_invalid_receipt": 0, "unexplained": 0, "probation_assignments_all_attempts": 1,
                          "probation_assignments_retries": 0, "scheduler_initiated_reassignment": 0})
        self.assertEqual(per["lease_timeout"]["events_jsonl"], "timeout")
        retries = [r for r in self.rows("retransmission_per_assignment.csv") if r["run_id"] == rid]
        failed = next(r for r in retries if r["cause"] == "agent_reported_failure")
        self.assertEqual((failed["chunk"], failed["attempt"], failed["previous_agent"]), ("2", "2", "normal-2"))
        self.assertEqual(failed["agent_log_error"], "fetch chunk: context deadline exceeded")
        self.assertEqual(failed["assignment_reason"], "fallback_no_healthy_agent")
        sec = [r for r in retries if r["cause"] == "receiver_rejected_security"]
        self.assertEqual(sorted(r["chunk"] for r in sec), ["0", "5"])
        self.assertTrue(all(r["cause_reason"] == "hash_mismatch" and r["previous_agent_truth"] == "persistently_malicious" for r in sec))

    def test_malicious_timeline_shows_probation_cycle(self):
        self.assertEqual(self.run_diag()[0], 0)
        tl = [r for r in self.rows("malicious_timeline.csv") if r["run_id"] == self.x34[0]]
        events = [(r["event"], r["status"], r["note"]) for r in tl]
        self.assertIn(("assignment", "probation", "probation assignment"), events)
        expiries = [r for r in tl if r["event"] == "quarantine_expiry (derived)"]
        self.assertEqual([float(r["t_rel_s"]) for r in expiries], [30.56, 61.56])
        reasons = [r["reason"] for r in tl if r["event"] == "agent_state_transition"]
        self.assertEqual(reasons, ["adaptive_security_evidence_threshold", "security_failure_during_probation:hash_mismatch"])
        self.assertEqual([float(r["t_rel_s"]) for r in tl], sorted(float(r["t_rel_s"]) for r in tl))

    def test_reassignment_numerator_and_denominator(self):
        self.assertEqual(self.run_diag()[0], 0)
        rid = self.x34[0]
        chunks = {r["chunk"]: r for r in self.rows("reassignment_chunks.csv") if r["run_id"] == rid}
        self.assertEqual({c: (r["first_failure_cause"], r["class"], r["in_rate"]) for c, r in chunks.items()},
                         {"0": ("security", "other_agent", "True"), "2": ("transport_or_timeout", "same_agent", "True"),
                          "3": ("transport_or_timeout", "other_agent", "True"), "4": ("write_failed", "other_agent", "False"),
                          "5": ("security", "other_agent", "True")})
        self.assertEqual(chunks["2"]["completed_by"], "normal-2")
        ex = next(r for r in self.rows("metric_explanation_per_run.csv") if r["run_id"] == rid)
        self.assertEqual((ex["completed_by_other_agent_numerator"], ex["reassigned_chunks_denominator"]), ("3", "4"))
        self.assertEqual(ex["denominator_chunks"], "0 2 3 5")
        self.assertEqual(ex["not_by_other_agent"], "2:same_agent:normal-2")
        self.assertEqual(ex["assignments_to_isolated_after"], "1")
        self.assertAlmostEqual(float(ex["retransmission_ratio_total"]), 5 * CH / (64 << 20))

    def test_values_equal_the_supplement_analysis(self):
        self.assertEqual(self.run_diag()[0], 0)
        out2 = self.f.tmp / "analysis-out"
        err, so = io.StringIO(), io.StringIO()
        with redirect_stderr(err), redirect_stdout(so):
            self.assertEqual(X.main(self.f.argv(**{"--out": out2})), 0, err.getvalue())
        with open(out2 / "metrics_per_run.csv", encoding="utf-8") as fh:
            ana = {r["run_id"]: r for r in csv.DictReader(fh)}
        for ex in self.rows("metric_explanation_per_run.csv"):
            a = ana[ex["run_id"]]
            for k in ("retransmission_ratio_total", "reassignment_other_agent_rate", "assignments_to_isolated_after"):
                self.assertEqual(ex[k], a[k], (ex["run_id"], k))

    def test_unexplained_and_revocation(self):
        rid = self.x34[1]
        events = rich_events()
        events.insert(6, assign(1.45, "normal-3", 9, 1))
        events.insert(7, ev(1.46, "agent_revocation_enforced", "normal-3", status="revoked"))
        events.insert(8, assign(1.47, "normal-1", 9, 2))
        events.insert(9, assign(1.48, "normal-2", 10, 2))
        events.insert(10, ev(1.49, "result", "normal-1", 9, 2, "completed"))
        events.insert(11, ev(1.495, "result", "normal-2", 10, 2, "completed"))
        write_events(self.f.sup / rid, events)
        self.assertEqual(self.run_diag()[0], 0)
        retries = {(r["chunk"], r["attempt"]): r["cause"] for r in self.rows("retransmission_per_assignment.csv") if r["run_id"] == rid}
        self.assertEqual(retries[("9", "2")], "key_revocation_release")
        self.assertEqual(retries[("10", "2")], "unexplained")

    def test_definitions_point_at_existing_lines(self):
        self.assertEqual(self.run_diag()[0], 0)
        refs = self.rows("code_references.csv")
        local = [r["source"] for r in refs if r["source"].startswith("analysis/")]
        self.assertEqual(len(local), 4)
        for src in local:
            for part in src.split(", "):
                part = part.replace("per run ", "")
                path, line = part.rsplit(":", 1)
                self.assertNotEqual(line, "?", src)
                text = (T.HERE.parent.parent.parent / path).read_text(encoding="utf-8").splitlines()[int(line) - 1]
                self.assertTrue(text.strip(), src)
        md = (self.out / "DIAGNOSIS.md").read_text(encoding="utf-8")
        self.assertIn("48e12c3", md)


class Refuses(Base):
    def test_output_exists(self):
        self.out.mkdir()
        self.assertEqual(self.run_diag()[0], 2)
        self.assertEqual(list(self.out.iterdir()), [])

    def test_selection_rule_applies(self):
        self.f.edit_json(self.f.sup / self.x34[0] / "netem-summary.json", effective=False)
        code, msg = self.run_diag()
        self.assertEqual(code, 3, msg)
        self.assertIn("netem-summary.json not effective", msg)
        self.assertFalse(self.out.exists())

    def test_control_rule_applies(self):
        self.f.edit_json(self.f.formal / f"batch-map-{T.B_F}.json", export_permitted=False)
        code, msg = self.run_diag()
        self.assertEqual(code, 3, msg)
        self.assertFalse(self.out.exists())

    def test_frozen_evidence_check_stops(self):
        write_events(self.f.sup / self.x34[0], T.events_for(15.0, write_failed_unretried=True))
        code, msg = self.run_diag()
        self.assertEqual(code, 4, msg)
        self.assertFalse(self.out.exists())

    def test_cross_check_against_descriptive_stops(self):
        saved = G.D.reassignment_rows

        def wrong(run, events):
            r = saved(run, events)
            r["security_other_agent"] += 1
            return r
        G.D.reassignment_rows = wrong
        try:
            code, msg = self.run_diag()
        finally:
            G.D.reassignment_rows = saved
        self.assertEqual(code, 4, msg)
        self.assertIn("descriptive", msg)
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
