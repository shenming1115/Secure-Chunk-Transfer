"""Tests of the S2 analysis input export on synthetic attempt directories (no
formal data). Run from analysis/: python -m unittest discover -s export/tests -t ."""
import csv
import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent.parent))
import s2_export as X  # noqa: E402
from trustan.runs import discover_runs  # noqa: E402  the pre-registered analysis' own loader (read only)
from trustan.s2 import S2AnalysisError, validate_inputs  # noqa: E402

B1, B3, BD2 = "fl2sg20261109T100000aaaaaaa1", "fl2sg20261110T080000ccccccc3", "fl2sg20261109T12265593927fc5"
CONFIG = {
    "formal_budget_seconds": None,
    "s2_locked_parameters": {"het_executable": True, "het_rate_limit_bytes_per_second": 1048576,
                             "budgets_seconds": {"centre": 60}},
    "s2_conditions": {
        "X21": {"scenario": "metadata-tamper-offset", "mode": "dual-trust-adaptive", "variant": "full", "budget_class": "centre", "expected_runs": 2},
        "X02": {"scenario": "persistent-malicious", "mode": "static-round-robin", "variant": "full", "budget_class": "centre", "expected_runs": 1},
        "X32": {"scenario": "persistent-malicious", "mode": "dual-trust-adaptive", "variant": "netem-delay50", "budget_class": "netem-delay50", "expected_runs": 0},
    },
}


def wj(path, data):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data), encoding="utf-8")


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def make_attempt(att, run_id, planned, batch, cid, outcome, effective=None, eligible=True, validation="VERIFIED", kind="s2"):
    c = CONFIG["s2_conditions"].get(cid, CONFIG["s2_conditions"]["X21"])
    d = att / run_id
    wj(d / "request.json", {"kind": kind, "run_id": run_id, "planned_run_id": planned, "sg_batch_id": batch})
    wj(d / "run.json", {"run_id": run_id, "outcome": outcome, "startup": "gate", "budget_seconds": 60, "mode": c["mode"],
                        "scenario": c["scenario"], "variant": c["variant"], "file_size_mb": 64,
                        "ground_truth": {"attack-agent": "persistently_malicious", "normal-agent": "honest"}})
    events = [{"timestamp": "2026-11-09T10:00:00Z", "type": "session_lifecycle"}]
    if outcome == "PASS":
        events.append({"timestamp": "2026-11-09T10:00:20Z", "type": "final", "status": "verified", "bytes": 64 << 20})
    (d / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
    wj(d / "orchestration.json", {"effective_outcome": effective or outcome, "analysis_eligible": eligible,
                                  "batch_validation": validation, "raw_run_json_sha256": sha(d / "run.json")})
    (d / "checkpoint.json").write_text("{}")
    (d / "coordinator.log").write_text("2026/11/09 10:00:01 summary total=256 requeues=0\n")
    (d / "fault-attack-agent.jsonl").write_text('{"ts": "2026-11-09T10:00:01Z", "agent_id": "attack-agent", "kind": "metadata_tamper"}\n')
    return d


def batch_entry(att, run_id, validation="VERIFIED", eligible=True):
    d = att / run_id
    return {"run_id": run_id, "validation": validation, "analysis_eligible": eligible,
            "effective_outcome": json.loads((d / "orchestration.json").read_text())["effective_outcome"],
            "raw_run_json_sha256": sha(d / "run.json")}


class ExportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        att = self.att = self.tmp / "attempts"
        make_attempt(att, "S2-X21-a-r1", "S2-X21-a-r1", B1, "X21", "PASS")
        make_attempt(att, "S2-X21-a-r2", "S2-X21-a-r2", B1, "X21", "INCOMPLETE", eligible=False)          # harness INCOMPLETE
        make_attempt(att, "S2-X21-a-r2-retry1", "S2-X21-a-r2", BD2, "X21", "PASS", effective="INCOMPLETE",  # quarantined raw PASS
                     eligible=False, validation="SG_BATCH_UNVERIFIABLE_SEALED")
        sel = make_attempt(att, "S2-X21-a-r2-retry2", "S2-X21-a-r2", B3, "X21", "PASS")
        (sel / "source.bin").write_bytes(b"payload leftover")
        (sel / "nats-data").mkdir()
        (sel / "nats-data" / "x").write_text("js")
        make_attempt(att, "S2-X02-b-r1", "S2-X02-b-r1", B1, "X02", "FAIL")
        make_attempt(att, "S2-PILOT-het-K04-r1", "S2-PILOT-het-K04-r1", B1, "X21", "PASS", eligible=False, kind="s2-pilot")
        self.write_maps()
        self.cfg = self.tmp / "hypotheses-s2.json"
        wj(self.cfg, CONFIG)
        self.out = self.tmp / "export"

    def write_maps(self, b3_export=True):
        att = self.att
        wj(att / "attempt-map.json", {"schema": "formal-attempt-map-v1", "planned": {
            "S2-X21-a-r1": {"attempts": [], "selected_attempt": "S2-X21-a-r1"},
            "S2-X21-a-r2": {"attempts": [], "selected_attempt": "S2-X21-a-r2-retry2", "invalidated_selected_attempt": "S2-X21-a-r2-retry1"},
            "S2-X02-b-r1": {"attempts": [], "selected_attempt": "S2-X02-b-r1"},
            "S2-PILOT-het-K04-r1": {"attempts": [], "selected_attempt": "S2-PILOT-het-K04-r1"}}})
        wj(att / f"batch-map-{B1}.json", {"export_permitted": True, "runs": [batch_entry(att, r) for r in ("S2-X21-a-r1", "S2-X02-b-r1")]
                                          + [batch_entry(att, "S2-X21-a-r2", eligible=False)]})
        wj(att / f"batch-map-{B3}.json", {"export_permitted": b3_export, "runs": [batch_entry(att, "S2-X21-a-r2-retry2")]})
        wj(att / f"batch-map-{BD2}.json", {"status": "SG_BATCH_UNVERIFIABLE_SEALED", "export_permitted": False,
                                           "runs": [batch_entry(att, "S2-X21-a-r2-retry1", "SG_BATCH_UNVERIFIABLE_SEALED", False)]})

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def digest(self):
        return [(p.relative_to(self.att).as_posix(), sha(p)) for p in sorted(self.att.rglob("*")) if p.is_file()]

    def run_export(self):
        return X.main(["--attempts", str(self.att), "--config", str(self.cfg), "--out", str(self.out)])

    def test_exports_exactly_the_selected_eligible_attempts(self):
        before = self.digest()
        self.assertEqual(self.run_export(), 0)
        self.assertEqual(self.digest(), before)                                   # attempt root never written
        self.assertEqual(sorted(p.name for p in (self.out / "runs").iterdir()), ["S2-X02-b-r1", "S2-X21-a-r1", "S2-X21-a-r2-retry2"])
        sel = self.out / "runs" / "S2-X21-a-r2-retry2"
        self.assertFalse((sel / "source.bin").exists() or (sel / "nats-data").exists())
        for name in ("run.json", "events.jsonl", "checkpoint.json", "coordinator.log", "fault-attack-agent.jsonl", "orchestration.json"):
            self.assertEqual(sha(sel / name), sha(self.att / "S2-X21-a-r2-retry2" / name))
        with open(self.out / "excluded_attempts.csv", encoding="utf-8") as f:
            ex = {r["run_id"]: r["reason"] for r in csv.DictReader(f)}
        self.assertEqual(ex, {"S2-X21-a-r2": "not_selected", "S2-X21-a-r2-retry1": "sg_batch_unverifiable_sealed",
                              "S2-PILOT-het-K04-r1": "pilot"})
        m = json.loads((self.out / "EXPORT-MANIFEST.json").read_text())
        self.assertEqual((m["exported_runs"], m["per_condition"], m["outcomes"]), (3, {"X02": 1, "X21": 2}, {"PASS": 2, "FAIL": 1}))
        for line in (self.out / "SHA256SUMS").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(sha(self.out / rel), digest)

    def test_pre_registered_input_check_passes_on_export_and_stops_on_raw_root(self):
        self.assertEqual(self.run_export(), 0)
        runs = discover_runs(self.out / "runs")
        result = validate_inputs(CONFIG, runs)
        self.assertEqual(result["runs_by_condition"], {"X02": 1, "X21": 2})
        self.assertEqual(sorted(r.outcome for r in runs), ["FAIL", "PASS", "PASS"])
        with self.assertRaises(S2AnalysisError) as raw:
            validate_inputs(CONFIG, discover_runs(self.att))
        self.assertIn("pilot runs never enter the analysis", str(raw.exception))
        self.assertIn("condition X21: 3 valid runs, expected 2", str(raw.exception))     # the quarantined raw PASS counted

    def test_refuses_when_a_condition_count_differs(self):
        cfg = json.loads(json.dumps(CONFIG))
        cfg["s2_conditions"]["X21"]["expected_runs"] = 3
        wj(self.cfg, cfg)
        self.assertEqual(self.run_export(), 3)
        self.assertFalse(self.out.exists())

    def test_refuses_a_selected_attempt_of_a_batch_not_export_permitted(self):
        self.write_maps(b3_export=False)
        self.assertEqual(self.run_export(), 3)
        self.assertFalse(self.out.exists())

    def test_refuses_when_run_json_differs_from_the_recorded_sha(self):
        p = self.att / "S2-X21-a-r1" / "run.json"
        data = json.loads(p.read_text())
        data["outcome"] = "PASS"
        data["seed"] = 1
        p.write_text(json.dumps(data))
        self.assertEqual(self.run_export(), 3)
        self.assertFalse(self.out.exists())

    def test_refuses_if_the_quarantined_attempt_were_selected(self):
        m = json.loads((self.att / "attempt-map.json").read_text())
        m["planned"]["S2-X21-a-r2"]["selected_attempt"] = "S2-X21-a-r2-retry1"
        wj(self.att / "attempt-map.json", m)
        self.assertEqual(self.run_export(), 3)
        self.assertFalse(self.out.exists())

    def test_refuses_missing_events(self):
        (self.att / "S2-X02-b-r1" / "events.jsonl").unlink()
        self.assertEqual(self.run_export(), 3)
        self.assertFalse(self.out.exists())

    def test_refuses_an_existing_output_directory(self):
        self.out.mkdir()
        self.assertEqual(self.run_export(), 2)


if __name__ == "__main__":
    unittest.main()
