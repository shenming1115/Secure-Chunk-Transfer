"""Tests of the netem supplement analysis on synthetic attempt directories (no
real data). Run from analysis/:
    python -m unittest discover -s supplement/tests -t . -v
Every selection rule has a test that breaks exactly that rule and checks that
the analysis refuses and writes nothing."""
import csv
import hashlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent.parent))
import s2_supplement_analysis as X  # noqa: E402

COLUMNS = ["run_id", "phase", "condition_id", "scenario", "mode", "variant", "repetition", "seed", "flag_set",
           "lease_seconds", "file_mib", "chunk_kib", "agents", "fixture", "stale_fixture", "budget_class",
           "scheduler_config", "scheduler_config_sha256"]
PM, AD = "persistent-malicious", "dual-trust-adaptive"
CFG_SHA = "c" * 64
NETEM_COMPLETION = {"X32": 16.5, "X33": 15.2, "X34": 66.0, "B01": 12.0}
B_N1, B_N1B, B_N2, B_F = ("fl2sg20261110T064449b1540669", "fl2sg20261110T074832fad77f80",
                          "fl2sg20261110T082044ae8717fe", "fl2sg20261109T100000aaaaaaa1")
T0 = datetime(2026, 11, 10, 8, 30, tzinfo=timezone.utc)
AGENTS = [["attack-agent", "persistently_malicious"], ["normal-1", "honest"], ["normal-2", "honest"], ["normal-3", "honest"]]


def ts(sec):
    return (T0 + timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "123Z"


def wj(path, data):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data, indent=1), encoding="utf-8")


def rj(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def plan_row(cid, rep, phase, variant, budget_class, seed):
    return {"run_id": f"S2-{cid}-{PM}-{AD}-{variant}-r{rep}", "phase": phase, "condition_id": cid, "scenario": PM,
            "mode": AD, "variant": variant, "repetition": str(rep), "seed": str(seed), "flag_set": "F",
            "lease_seconds": "10", "file_mib": "64", "chunk_kib": "256", "agents": "4", "fixture": "64mib-v2",
            "stale_fixture": "", "budget_class": budget_class, "scheduler_config": "config/scheduler.example.json",
            "scheduler_config_sha256": CFG_SHA}


def make_plan(path, b01_overrides=None):
    rows = []
    for i in range(1, 401):
        if 10 <= i <= 14:
            r = plan_row("B01", i - 9, "2-bridging", "full", "centre", 26020000 + i)
            r.update(b01_overrides or {})
        else:
            r = plan_row("K99", i, "1-confirmatory", "full", "centre", 26000000 + i)
            r["mode"] = "static-round-robin"
        rows.append(r)
    for cid, variant in (("X32", "netem-delay50"), ("X33", "netem-loss05"), ("X34", "netem-rate20")):
        for rep in range(1, 6):
            rows.append(plan_row(cid, rep, "5-netem", variant, variant, 26110000 + rep * 1000 + len(rows)))
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    return rows


def as_request_row(row):
    r = dict(row)
    for k in X.INT_KEYS:
        r[k] = int(r[k])
    return r


def events_for(completion, write_failed_unretried=False):
    E = []
    E.append({"timestamp": ts(0), "type": "session_lifecycle", "status": "active", "reason": "coordinator_started"})
    E.append({"timestamp": ts(1.0), "type": "assignment", "agent_id": "attack-agent", "chunk_index": 0, "attempt": 1, "bytes": 262144})
    E.append({"timestamp": ts(1.1), "type": "assignment", "agent_id": "normal-1", "chunk_index": 1, "attempt": 1, "bytes": 262144})
    E.append({"timestamp": ts(1.5), "type": "result", "agent_id": "attack-agent", "chunk_index": 0, "attempt": 1,
              "status": "rejected", "reason": "hash_mismatch"})
    E.append({"timestamp": ts(1.55), "type": "agent_state_transition", "agent_id": "attack-agent", "status": "quarantined",
              "reason": "adaptive_security_evidence_threshold", "metrics": {"from": "healthy", "to": "quarantined"}})
    E.append({"timestamp": ts(1.56), "type": "quarantine", "agent_id": "attack-agent", "status": "quarantined", "metrics": {"penalty": 6}})
    E.append({"timestamp": ts(2.0), "type": "assignment", "agent_id": "normal-2", "chunk_index": 0, "attempt": 2, "bytes": 262144})
    E.append({"timestamp": ts(2.5), "type": "result", "agent_id": "normal-2", "chunk_index": 0, "attempt": 2, "status": "completed"})
    if write_failed_unretried:
        E.append({"timestamp": ts(2.55), "type": "result", "agent_id": "normal-1", "chunk_index": 1, "attempt": 1,
                  "status": "rejected", "reason": "write_failed"})
    else:
        E.append({"timestamp": ts(2.6), "type": "result", "agent_id": "normal-1", "chunk_index": 1, "attempt": 1, "status": "completed"})
    E.append({"timestamp": ts(1.0 + completion), "type": "final", "status": "verified", "bytes": 64 << 20,
              "metrics": {"receiver_crypto_timing_complete": True, "receiver_chunk_hash_nanoseconds": 170_000_000,
                          "receiver_chunk_auth_nanoseconds": 20_000_000, "receiver_final_hash_nanoseconds": 90_000_000}})
    return E


def make_attempt(root, run_id, planned, row, kind, batch, outcome="PASS", completion=15.0, netem=True,
                 pilot=False, startup="gate", budget=None, incomplete_reason=""):
    d = Path(root) / run_id
    req = {"schema": "dc-single-request-v1", "kind": kind, "run_id": run_id, "planned_run_id": planned,
           "sg_batch_id": batch, "run_dir": str(d), "plan_sha256": "" if pilot else X.PLAN_SHA256,
           "row": as_request_row(row), "s2": {"agents": [a + ["spec"] for a in AGENTS]}, "budget_seconds": budget}
    wj(d / "request.json", req)
    raw = {"run_id": run_id, "outcome": outcome, "startup": startup, "budget_seconds": budget, "mode": row["mode"],
           "scenario": row["scenario"], "variant": row["variant"], "repetition": int(row["repetition"]),
           "seed": int(row["seed"]), "file_size_mb": 64, "received_matches_source": outcome == "PASS",
           "ground_truth": {a: t for a, t in AGENTS}}
    if incomplete_reason:
        raw["incomplete_reason"] = incomplete_reason
    wj(d / "run.json", raw)
    (d / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events_for(completion)), encoding="utf-8")
    eligible = outcome in ("PASS", "FAIL") and not pilot
    wj(d / "orchestration.json", {"effective_outcome": outcome, "analysis_eligible": eligible, "batch_validation": "VERIFIED",
                                  "raw_run_json_sha256": sha(d / "run.json"), "cleanup_complete": True})
    (d / "coordinator.log").write_text("2026/11/10 08:30:20 summary total=256 requeues=0\n", encoding="utf-8")
    (d / "fault-attack-agent.jsonl").write_text(json.dumps({"ts": ts(1.2), "agent_id": "attack-agent", "kind": "hash_corrupt",
                                                            "chunk": 0, "attempt": 1}) + "\n", encoding="utf-8")
    for i, role in enumerate(["nats", "receiver", "a0", "a1", "a2", "a3", "coordinator"]):
        wj(d / f"counters-start-{role}.json", {"cpu_stat": {"usage_usec": 1000}, "monotonic": 10.0, "memory_events": {"oom": 0}})
        if role != "coordinator":
            wj(d / f"counters-end-{role}.json", {"cpu_stat": {"usage_usec": 1000 + (i + 1) * 400_000}, "monotonic": 40.0,
                                                 "memory_events": {"oom": 0}})
    (d / "dc-guard.jsonl").write_text(json.dumps({"role": "coordinator", "sample": {"cpu_stat": {"usage_usec": 301000}}}) + "\n",
                                      encoding="utf-8")
    if netem:
        prof = row["budget_class"] if not pilot else row["budget_class"]
        dropped = 220 if prof == "netem-loss05" else 0
        wj(d / "netem-summary.json", {
            "schema": "s2-netem-summary-v2", "profile": prof, "netem": ["delay", "50ms", "5ms"], "effective": True,
            "validity_checks": {"mirred_effective": True, "mean_packet_le_1500": True, "gro_off_during_run": True,
                                "rx_gro_hw_off_during_run": True, "route_unchanged": True},
            "mirred": {"bytes": 70_000_000, "packets": 50_000}, "netem_qdisc": {"bytes": 70_000_000, "packets": 50_000,
                                                                               "dropped": dropped, "overlimits": 0},
            "mean_packet_bytes": 1400.0, "connect_ms_before": 6.5, "connect_ms_applied": 56.5 if prof == "netem-delay50" else 6.6,
            "gro_before": "on", "gro_end_of_run": "off", "gro_after_clear": "on", "rx_gro_hw_before": "on",
            "rx_gro_hw_end_of_run": "off", "rx_gro_hw_after_clear": "on", "route_unchanged": True,
            "nstat_delta_host": {"TcpRetransSegs": 3}})
        wj(d / "memory-peak.json", {"schema": "s2-memory-peak-v1", "roles": {
            "receiver": {"peak_bytes": 82_000_000, "sources": ["cgroup memory.peak (guard samples)"], "samples": 30, "errors": []},
            "coordinator": {"peak_bytes": None, "sources": [], "samples": 0, "errors": ["final cgroup: gone"]},
            "slice": {"peak_bytes": 152_000_000, "sources": ["cgroup memory.peak (guard samples)"], "samples": 30, "errors": []}}})
    return d


class Fixture:
    """A complete, valid input set: 15 supplement runs (n2), 9 pilots (n1b),
    the n1 INCOMPLETE pilot 42, and 5 B01 control runs plus an older attempt."""

    def __init__(self, tmp, b01_overrides=None):
        t = Path(tmp)
        self.tmp = t
        self.plan = t / "orch" / "plan.csv"
        self.plan.parent.mkdir(parents=True)
        rows = make_plan(self.plan, b01_overrides)
        X.PLAN_SHA256 = sha(self.plan)
        self.params = t / "orch" / "S2-SUPPLEMENT-PARAMETERS.json"
        wj(self.params, {"status": "locked", "budgets_seconds": {"netem-delay50": 50, "netem-loss05": 50, "netem-rate20": 220}})
        self.config = t / "hypotheses-s2.json"
        conds = {"B01": {"scenario": PM, "mode": AD, "variant": "full", "budget_class": "centre", "expected_runs": 5}}
        for cid, v in (("X32", "netem-delay50"), ("X33", "netem-loss05"), ("X34", "netem-rate20")):
            conds[cid] = {"scenario": PM, "mode": AD, "variant": v, "budget_class": v, "expected_runs": 0}
        wj(self.config, {"quarantine_penalty": 6, "penalties": {}, "s2_conditions": conds,
                         "s2_locked_parameters": {"budgets_seconds": {"centre": 60}}})
        self.sup = t / "s2" / "attempts-supplement"
        self.formal = t / "s2" / "attempts"
        budgets = {"netem-delay50": 50, "netem-loss05": 50, "netem-rate20": 220, "centre": 60}
        smap, fmap = {"schema": "formal-attempt-map-v1", "planned": {}}, {"schema": "formal-attempt-map-v1", "planned": {}}
        maps = {B_N1: [], B_N1B: [], B_N2: [], B_F: []}
        self.netem_rows = rows[400:415]
        for row in self.netem_rows:
            d = make_attempt(self.sup, row["run_id"], row["run_id"], row, "s2-supplement", B_N2,
                             completion=NETEM_COMPLETION[row["condition_id"]] + int(row["repetition"]) * 0.1,
                             budget=budgets[row["budget_class"]])
            smap["planned"][row["run_id"]] = {"attempts": [{"run_id": row["run_id"]}], "selected_attempt": row["run_id"]}
            maps[B_N2].append(d)
        for i, (cls, cid) in enumerate([("netem-delay50", "X32")] * 3 + [("netem-loss05", "X33")] * 3 + [("netem-rate20", "X34")] * 3):
            idx = 42 + i
            rid = f"S2-PILOT-{cls}-{cid}-r{i % 3 + 1}"
            prow = plan_row(cid, i % 3 + 1, "pilot", cls, cls, 26100000 + 10 * idx)
            prow["run_id"] = rid
            if idx == 42:
                d = make_attempt(self.sup, rid, rid, prow, "s2-supplement-pilot", B_N1, outcome="INCOMPLETE", pilot=True,
                                 budget=600, incomplete_reason="harness_failure:netem_invalid:mean_packet_le_1500")
                maps[B_N1].append(d)
                rid2 = rid + "-retry1"
                d = make_attempt(self.sup, rid2, rid, prow, "s2-supplement-pilot", B_N1B, pilot=True, budget=600)
                smap["planned"][rid] = {"attempts": [{"run_id": rid}, {"run_id": rid2}], "selected_attempt": rid2}
            else:
                d = make_attempt(self.sup, rid, rid, prow, "s2-supplement-pilot", B_N1B, pilot=True, budget=600)
                smap["planned"][rid] = {"attempts": [{"run_id": rid}], "selected_attempt": rid}
            maps[B_N1B].append(d)
        self.control_rows = rows[9:14]
        for row in self.control_rows:
            d = make_attempt(self.formal, row["run_id"], row["run_id"], row, "s2", B_F, netem=False,
                             completion=NETEM_COMPLETION["B01"] + int(row["repetition"]) * 0.1, budget=60)
            fmap["planned"][row["run_id"]] = {"attempts": [{"run_id": row["run_id"]}], "selected_attempt": row["run_id"]}
            maps[B_F].append(d)
        wj(self.sup / "attempt-map.json", smap)
        wj(self.formal / "attempt-map.json", fmap)
        for batch, dirs in maps.items():
            self.write_batch_map(batch, dirs)
        self.out = t / "out"

    def write_batch_map(self, batch, dirs, export=True):
        parent = dirs[0].parent
        runs = []
        for d in dirs:
            raw, outer = rj(d / "run.json"), rj(d / "orchestration.json")
            runs.append({"run_id": d.name, "validation": outer["batch_validation"], "analysis_eligible": outer["analysis_eligible"],
                         "effective_outcome": outer["effective_outcome"], "raw_run_json_sha256": sha(d / "run.json"),
                         "raw_outcome": raw["outcome"]})
        wj(parent / f"batch-map-{batch}.json", {"schema": "sg-batch-run-map-v1", "batch_id": batch, "status": "VERIFIED",
                                                "export_permitted": export, "runs": runs})

    def argv(self, **over):
        a = {"--supplement-attempts": self.sup, "--formal-attempts": self.formal, "--plan": self.plan,
             "--supplement-parameters": self.params, "--config": self.config, "--out": self.out}
        a.update(over)
        return [x for k, v in a.items() for x in (k, str(v))]

    def run(self, **over):
        err, out = io.StringIO(), io.StringIO()
        with redirect_stderr(err), redirect_stdout(out):
            code = X.main(self.argv(**over))
        return code, err.getvalue() + out.getvalue()

    def first(self, cid="X33"):
        return next(r for r in self.netem_rows if r["condition_id"] == cid)

    def edit_json(self, path, **changes):
        data = rj(path)
        data.update(changes)
        wj(path, data)

    def reseal(self, d):
        """Refresh orchestration.json and the batch map after run.json changed."""
        self.edit_json(d / "orchestration.json", raw_run_json_sha256=sha(d / "run.json"))
        batch = rj(d / "request.json")["sg_batch_id"]
        self.write_batch_map(batch, [d.parent / r["run_id"] for r in rj(d.parent / f"batch-map-{batch}.json")["runs"]])


class Base(unittest.TestCase):
    def setUp(self):
        self.saved = X.PLAN_SHA256
        self._tmp = tempfile.TemporaryDirectory()
        self.f = Fixture(self._tmp.name)

    def tearDown(self):
        X.PLAN_SHA256 = self.saved
        self._tmp.cleanup()

    def refused(self, text, code=3, **over):
        got, msg = self.f.run(**over)
        self.assertEqual(got, code, msg)
        self.assertIn(text, msg)
        self.assertFalse(self.f.out.exists(), "nothing may be written on refusal")


class Accepts(Base):
    def test_valid_inputs_write_every_output(self):
        code, msg = self.f.run()
        self.assertEqual(code, 0, msg)
        out = self.f.out
        expected = {"included_runs.csv", "excluded_attempts.csv", "metrics_per_run.csv", "metrics_by_condition.csv",
                    "cpu_per_run_role.csv", "cpu_by_condition_role.csv", "isolation_per_agent.csv", "comparison_vs_B01.csv",
                    "COMPARISON.md", "netem_evidence_per_run.csv", "netem_evidence_by_condition.csv",
                    "memory_peak_per_run_role.csv", "memory_peak_by_condition_role.csv", "SUMMARY.json", "README.md", "SHA256SUMS"}
        self.assertEqual({p.name for p in out.iterdir()}, expected)
        for line in (out / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ")
            self.assertEqual(sha(out / name), digest)
        self.assertEqual(len((out / "SHA256SUMS").read_text().splitlines()), len(expected) - 1)
        s = rj(out / "SUMMARY.json")
        self.assertEqual(s["per_condition"], {"X32": 5, "X33": 5, "X34": 5, "B01": 5})
        self.assertEqual(s["third_party_modules_loaded"], [])
        self.assertEqual(s["medians"]["X34"]["completion_seconds"], 66.3)
        self.assertEqual(s["medians"]["B01"]["completion_seconds"], 12.3)
        self.assertEqual(s["trustan_condition_summary"]["X32"]["runs"], 5)
        self.assertEqual(s["trustan_condition_summary"]["X32"]["fpr_confirmatory_quarantined"], {"k": 0, "n": 15})
        self.assertIn("nstat", " ".join(s["limitations"]))

    def test_exclusions_list_pilots_and_the_n1_incomplete(self):
        self.assertEqual(self.f.run()[0], 0)
        with open(self.f.out / "excluded_attempts.csv", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        self.assertEqual(len(rows), 10)
        self.assertEqual({r["reason"] for r in rows}, {"pilot"})
        inc = [r for r in rows if r["raw_outcome"] == "INCOMPLETE"]
        self.assertEqual([r["run_id"] for r in inc], ["S2-PILOT-netem-delay50-X32-r1"])
        self.assertIn("mean_packet_le_1500", inc[0]["incomplete_reason"])
        with open(self.f.out / "included_runs.csv", encoding="utf-8") as fh:
            included = [r["run_id"] for r in csv.DictReader(fh)]
        self.assertFalse(any(r.startswith("S2-PILOT-") for r in included))

    def test_metrics_and_evidence_values(self):
        self.assertEqual(self.f.run()[0], 0)
        with open(self.f.out / "metrics_per_run.csv", encoding="utf-8") as fh:
            run = next(r for r in csv.DictReader(fh) if r["condition_id"] == "X32")
        self.assertAlmostEqual(float(run["retransmission_ratio_total"]), 262144 / (64 << 20))
        self.assertEqual(run["detection_rate"], "1.0")
        self.assertAlmostEqual(float(run["isolation_latency_s"]), 0.05, places=6)
        self.assertEqual(run["reassignment_other_agent_rate"], "1.0")
        self.assertAlmostEqual(float(run["receiver_blake3_chunk_hash_s"]), 0.17)
        with open(self.f.out / "netem_evidence_per_run.csv", encoding="utf-8") as fh:
            ev = list(csv.DictReader(fh))
        loss = [r for r in ev if r["condition_id"] == "X33"]
        self.assertTrue(all(r["netem_dropped"] == "220" for r in loss))
        self.assertEqual({r["rx_gro_hw_before_end_after"] for r in ev}, {"on/off/on"})
        delay = [r for r in ev if r["condition_id"] == "X32"]
        self.assertTrue(all(float(r["connect_ms_added"]) == 50.0 for r in delay))
        with open(self.f.out / "memory_peak_by_condition_role.csv", encoding="utf-8") as fh:
            mem = list(csv.DictReader(fh))
        recv = next(r for r in mem if r["condition_id"] == "X32-X34" and r["role"] == "receiver")
        self.assertEqual((recv["n"], recv["median"], recv["max"]), ("15", "82000000", "82000000"))
        coord = next(r for r in mem if r["condition_id"] == "X32-X34" and r["role"] == "coordinator")
        self.assertEqual((coord["n"], coord["missing"]), ("0", "15"))

    def test_comparison_header_names_the_offload_difference(self):
        self.assertEqual(self.f.run()[0], 0)
        header = (self.f.out / "comparison_vs_B01.csv").read_text(encoding="utf-8").splitlines()[0]
        self.assertIn("X32 netem-delay50 (GRO+rx-gro-hw OFF)", header)
        self.assertIn("B01 control (GRO+rx-gro-hw ON)", header)
        md = (self.f.out / "COMPARISON.md").read_text(encoding="utf-8")
        self.assertIn(X.OFFLOAD_NOTE, md)

    def test_no_third_party_module_is_imported(self):
        self.assertEqual(self.f.run()[0], 0)
        for name in ("numpy", "scipy", "matplotlib", "trustan.stats", "trustan.hypotheses", "trustan.report"):
            self.assertNotIn(name, sys.modules)


class RefusesInputs(Base):
    def test_output_directory_exists(self):
        self.f.out.mkdir()
        got, msg = self.f.run()
        self.assertEqual(got, 2)
        self.assertEqual(list(self.f.out.iterdir()), [])

    def test_plan_sha_differs(self):
        X.PLAN_SHA256 = "0" * 64
        self.refused("plan.csv SHA-256")

    def test_supplement_root_wrong_name(self):
        other = self.f.tmp / "s2" / "attempts-netem"
        shutil.copytree(self.f.sup, other)
        self.refused("must be named attempts-supplement", **{"--supplement-attempts": other})

    def test_same_directory_twice(self):
        self.refused("same directory", **{"--formal-attempts": self.f.sup})

    def test_attempt_map_schema(self):
        self.f.edit_json(self.f.sup / "attempt-map.json", schema="other")
        self.refused("not formal-attempt-map-v1")

    def test_non_pilot_row_outside_401_415(self):
        m = rj(self.f.sup / "attempt-map.json")
        m["planned"]["S2-B01-extra-r1"] = {"attempts": [], "selected_attempt": None}
        wj(self.f.sup / "attempt-map.json", m)
        self.refused("outside plan rows 401-415")

    def test_planned_row_without_selected_attempt(self):
        m = rj(self.f.sup / "attempt-map.json")
        m["planned"][self.f.first()["run_id"]]["selected_attempt"] = None
        wj(self.f.sup / "attempt-map.json", m)
        self.refused("no selected attempt")

    def test_kind_not_supplement(self):
        self.f.edit_json(self.f.sup / self.f.first()["run_id"] / "request.json", kind="s2")
        self.refused("request.json kind/run_id/planned_run_id")

    def test_request_row_differs_from_plan(self):
        d = self.f.sup / self.f.first()["run_id"]
        req = rj(d / "request.json")
        req["row"]["seed"] += 1
        wj(d / "request.json", req)
        self.refused("differs from the locked plan row")

    def test_request_plan_sha_differs(self):
        self.f.edit_json(self.f.sup / self.f.first()["run_id"] / "request.json", plan_sha256="1" * 64)
        self.refused("differs from the locked plan row")

    def test_selected_run_incomplete(self):
        d = self.f.sup / self.f.first()["run_id"]
        self.f.edit_json(d / "run.json", outcome="INCOMPLETE")
        self.f.reseal(d)
        self.refused("run.json outcome 'INCOMPLETE'")

    def test_not_analysis_eligible(self):
        self.f.edit_json(self.f.sup / self.f.first()["run_id"] / "orchestration.json", analysis_eligible=False)
        self.refused("not VERIFIED/analysis_eligible")

    def test_batch_validation_pending(self):
        self.f.edit_json(self.f.sup / self.f.first()["run_id"] / "orchestration.json", batch_validation="PENDING")
        self.refused("not VERIFIED/analysis_eligible")

    def test_run_json_changed_after_sealing(self):
        self.f.edit_json(self.f.sup / self.f.first()["run_id"] / "run.json", seed=1)
        self.refused("not VERIFIED/analysis_eligible/consistent")

    def test_batch_map_not_export_permitted(self):
        self.f.edit_json(self.f.sup / f"batch-map-{B_N2}.json", export_permitted=False)
        self.refused("export_permitted is not true")

    def test_batch_map_missing(self):
        (self.f.sup / f"batch-map-{B_N2}.json").unlink()
        self.refused("export_permitted is not true")

    def test_batch_map_entry_not_verified(self):
        p = self.f.sup / f"batch-map-{B_N2}.json"
        bm = rj(p)
        bm["runs"][0]["validation"] = "PENDING"
        wj(p, bm)
        self.refused("does not list it VERIFIED")

    def test_netem_not_effective(self):
        self.f.edit_json(self.f.sup / self.f.first()["run_id"] / "netem-summary.json", effective=False)
        self.refused("netem-summary.json not effective")

    def test_netem_validity_check_false(self):
        p = self.f.sup / self.f.first()["run_id"] / "netem-summary.json"
        s = rj(p)
        s["validity_checks"]["rx_gro_hw_off_during_run"] = False
        wj(p, s)
        self.refused("netem-summary.json not effective")

    def test_netem_profile_differs(self):
        self.f.edit_json(self.f.sup / self.f.first()["run_id"] / "netem-summary.json", profile="netem-delay50")
        self.refused("netem-summary.json not effective")

    def test_netem_summary_missing(self):
        (self.f.sup / self.f.first()["run_id"] / "netem-summary.json").unlink()
        self.refused("missing netem-summary.json")

    def test_labels_differ_from_condition(self):
        d = self.f.sup / self.f.first()["run_id"]
        self.f.edit_json(d / "run.json", variant="full")
        self.f.reseal(d)
        self.refused("labels differ from condition X33")

    def test_budget_differs_from_locked(self):
        d = self.f.sup / self.f.first()["run_id"]
        self.f.edit_json(d / "run.json", budget_seconds=600)
        self.f.reseal(d)
        self.refused("is not the locked 50")

    def test_appendix_not_locked(self):
        self.f.edit_json(self.f.params, status="TBD")
        self.refused("not locked")

    def test_trustan_load_run_invalid(self):
        d = self.f.sup / self.f.first()["run_id"]
        self.f.edit_json(d / "run.json", startup="legacy")
        self.f.reseal(d)
        self.refused("trustan.runs.load_run judges it INCOMPLETE")

    def test_control_kind(self):
        self.f.edit_json(self.f.formal / self.f.control_rows[0]["run_id"] / "request.json", kind="s2-supplement")
        self.refused("request.json kind/run_id/planned_run_id")

    def test_control_not_eligible(self):
        self.f.edit_json(self.f.formal / self.f.control_rows[0]["run_id"] / "orchestration.json", analysis_eligible=False)
        self.refused("not VERIFIED/analysis_eligible")

    def test_control_batch_not_export_permitted(self):
        self.f.edit_json(self.f.formal / f"batch-map-{B_F}.json", export_permitted=False)
        self.refused("export_permitted is not true")

    def test_control_without_selection(self):
        m = rj(self.f.formal / "attempt-map.json")
        del m["planned"][self.f.control_rows[2]["run_id"]]
        wj(self.f.formal / "attempt-map.json", m)
        self.refused("no selected attempt")

    def test_control_with_netem_file(self):
        wj(self.f.formal / self.f.control_rows[0]["run_id"] / "netem-summary.json", {"effective": True})
        self.refused("control run carries a netem-summary.json")

    def test_control_budget(self):
        d = self.f.formal / self.f.control_rows[0]["run_id"]
        self.f.edit_json(d / "run.json", budget_seconds=50)
        self.f.reseal(d)
        self.refused("is not the locked 60")


class RefusesPlanShape(unittest.TestCase):
    def test_control_differs_in_a_plan_field(self):
        saved = X.PLAN_SHA256
        with tempfile.TemporaryDirectory() as tmp:
            try:
                f = Fixture(tmp, b01_overrides={"agents": "8"})
                got, msg = f.run()
                self.assertEqual(got, 3, msg)
                self.assertIn("differ in a plan field", msg)
                self.assertFalse(f.out.exists())
            finally:
                X.PLAN_SHA256 = saved


class StopsOnFrozenCheck(Base):
    def test_unretried_write_failed_in_verified_run(self):
        d = self.f.sup / self.f.first()["run_id"]
        (d / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events_for(15.0, write_failed_unretried=True)),
                                        encoding="utf-8")
        self.refused("frozen consistency check", code=4)


if __name__ == "__main__":
    unittest.main()
