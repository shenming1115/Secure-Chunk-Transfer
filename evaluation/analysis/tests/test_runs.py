import json
import tempfile
import unittest
from pathlib import Path

from tests import synth
from trustan.runs import EVIDENCE_ERROR_PREFIX, INCOMPLETE, DuplicateRunIdError, discover_runs, load_run, normalize_label, normalize_scenario, variant_from_config


def stage5_dir(result="PASS", events=True, fault=True, profile=True, ground_truth=True, events_text=None):
    directory = Path(tempfile.mkdtemp())
    if result is not None:
        (directory / "result.json").write_text(json.dumps({"scenario": "temporary-timeout-recovery", "mode": "dual-trust-adaptive", "run_index": 3, "result": result}))
    if profile:
        (directory / "experiment-profile.json").write_text(json.dumps({"scenario": "temporary-timeout-recovery", "scheduling_mode": "dual-trust-adaptive", "scheduler_config": "config\\ablation.no-shared-network-awareness.json", "random_seed": 7, "experiment_id": "exp-1", "timeout_seconds": 120}))
    if ground_truth:
        (directory / "ground-truth.json").write_text(json.dumps({"temporary-agent": "intermittently_unavailable", "normal-agent": "honest"}))
    if fault:
        (directory / "fault-schedule.json").write_text(json.dumps({"definition": {"duration_ms": 2500, "affected_agents": ["temporary-agent"]}, "actual_start_utc": synth.ts(1.0)}))
    if events:
        text = events_text if events_text is not None else "\n".join(json.dumps(e) for e in [synth.start(0), synth.final(5)]) + "\n"
        (directory / "events.jsonl").write_text(text)
    return directory


def load_historical(directory):
    return load_run(directory, historical=True)


class Stage5AdapterTest(unittest.TestCase):
    """Historical stage5 data only (historical=True)."""

    def test_pass_run_metadata(self):
        run = load_historical(stage5_dir())
        # The harness name temporary-timeout-recovery maps to the
        # pre-registered scenario name.
        self.assertEqual((run.outcome, run.mode, run.scenario, run.variant, run.repetition, run.seed, run.run_id), ("PASS", "dual-trust-adaptive", "temporary-timeout-and-recovery", "no-shared-network-awareness", 3, 7, "exp-1"))
        self.assertEqual(run.budget_seconds, 120.0)
        self.assertEqual(run.faulted_honest_agents(), ["temporary-agent"])
        self.assertAlmostEqual((run.fault.end - run.fault.start).total_seconds(), 2.5)
        self.assertEqual(run.honest_agents(), ["normal-agent", "temporary-agent"])

    def test_fail_is_valid_data(self):
        run = load_historical(stage5_dir(result="FAIL"))
        self.assertTrue(run.valid)

    def test_manual_check_is_incomplete(self):
        run = load_historical(stage5_dir(result="MANUAL_CHECK"))
        self.assertEqual(run.outcome, INCOMPLETE)
        self.assertIn("MANUAL_CHECK", run.incomplete_reason)

    def test_missing_result_is_evidence_failure(self):
        run = load_historical(stage5_dir(result=None))
        self.assertEqual(run.outcome, INCOMPLETE)
        self.assertIn("evidence_write_failure", run.incomplete_reason)

    def test_torn_events_file_is_incomplete(self):
        run = load_historical(stage5_dir(events_text='{"type":"session_lifecycle","timestamp":"2026-01-01T00:00:00Z"}\n{"typ'))
        self.assertEqual(run.outcome, INCOMPLETE)
        self.assertIn("evidence_write_failure", run.incomplete_reason)
        self.assertEqual(load_historical(stage5_dir(events=False)).outcome, INCOMPLETE)

    def test_ground_truth_falls_back_to_result_events(self):
        directory = stage5_dir(ground_truth=False, fault=False)
        events = [synth.start(0), synth.result(1, "evil", ground_truth="persistently-malicious"), synth.result(2, "ok", ground_truth="honest"), synth.final(3)]
        (directory / "events.jsonl").write_text("\n".join(json.dumps(e) for e in events) + "\n")
        run = load_historical(directory)
        self.assertEqual(run.ground_truth, {"evil": "persistently_malicious", "ok": "honest"})
        self.assertEqual(run.malicious_agents(), ["evil"])


class FormalDataTest(unittest.TestCase):
    """Formal data: the outcome comes from run.json as written by the
    orchestration; the stage5 MANUAL_CHECK mapping is never applied."""

    def test_stage5_files_without_run_json_are_incomplete(self):
        run = load_run(stage5_dir())
        self.assertEqual(run.outcome, INCOMPLETE)
        self.assertIn("run.json missing", run.incomplete_reason)

    def test_outcome_is_taken_from_run_json(self):
        for outcome in ("PASS", "FAIL", "INCOMPLETE"):
            directory = Path(tempfile.mkdtemp())
            synth.write_run(directory, [synth.start(0), synth.final(1)], outcome=outcome, budget=120)
            run = load_run(directory)
            self.assertEqual((run.outcome, run.budget_seconds), (outcome, 120.0))

    def test_startup_must_be_the_gate(self):
        for startup in (None, "sleep1", "fixed-sleep"):
            directory = Path(tempfile.mkdtemp())
            synth.write_run(directory, [synth.start(0)], outcome="PASS", startup=startup)
            run = load_run(directory)
            self.assertEqual(run.outcome, INCOMPLETE, startup)
            self.assertIn("harness_failure: startup", run.incomplete_reason)
        directory = Path(tempfile.mkdtemp())
        synth.write_run(directory, [synth.start(0)], outcome="FAIL", startup="gate")
        self.assertEqual(load_run(directory).outcome, "FAIL")
        # an INCOMPLETE run keeps the orchestration's own reason
        directory = Path(tempfile.mkdtemp())
        synth.write_run(directory, [synth.start(0)], outcome="INCOMPLETE", reason="harness_failure: agent x not ready", startup="gate")
        self.assertEqual(load_run(directory).incomplete_reason, "harness_failure: agent x not ready")

    def test_failure_reason_and_output_check_are_read_from_run_json(self):
        directory = Path(tempfile.mkdtemp())
        synth.write_run(directory, [synth.start(0)], outcome="FAIL", failure_reason="coordinator_invariant_late_redelivery",
                        received_matches_source=True)
        run = load_run(directory)
        self.assertEqual((run.outcome, run.failure_reason, run.received_matches_source), ("FAIL", "coordinator_invariant_late_redelivery", True))
        # a sub-reason on a PASS run is ignored
        directory = Path(tempfile.mkdtemp())
        synth.write_run(directory, [synth.start(0)], outcome="PASS", failure_reason="budget_exceeded")
        self.assertEqual(load_run(directory).failure_reason, "")

    def test_historical_stage5_data_is_exempt_from_the_startup_rule(self):
        self.assertEqual(load_historical(stage5_dir()).outcome, "PASS")

    def test_manual_check_in_run_json_is_not_mapped(self):
        directory = Path(tempfile.mkdtemp())
        synth.write_run(directory, [synth.start(0)], outcome="MANUAL_CHECK")
        run = load_run(directory)
        self.assertEqual(run.outcome, INCOMPLETE)
        self.assertIn("invalid outcome", run.incomplete_reason)

    def test_scenario_alias(self):
        directory = Path(tempfile.mkdtemp())
        synth.write_run(directory, [synth.start(0)], scenario="temporary-timeout-recovery")
        self.assertEqual(load_run(directory).scenario, "temporary-timeout-and-recovery")
        self.assertEqual(normalize_scenario("temporary-timeout-and-recovery"), "temporary-timeout-and-recovery")
        self.assertEqual(normalize_scenario("slow-honest"), "slow-honest")
        self.assertEqual(normalize_scenario("shared-network-malicious-control"), "shared-network-fault-with-malicious-control")

    def test_discover_ignores_result_json_unless_historical(self):
        root = Path(tempfile.mkdtemp())
        historical = stage5_dir(events=False)
        historical.rename(root / "h")
        self.assertEqual(discover_runs(root), [])
        self.assertEqual([r.outcome for r in discover_runs(root, historical=True)], [INCOMPLETE])


class RunJsonTest(unittest.TestCase):
    def test_run_json_is_preferred_and_validated(self):
        directory = Path(tempfile.mkdtemp())
        synth.write_run(directory, [synth.start(0), synth.final(1)], outcome="pass", ground_truth={"a": "Slow-Honest"})
        run = load_run(directory)
        self.assertEqual((run.outcome, run.source, run.ground_truth), ("PASS", "run.json", {"a": "slow_honest"}))
        # Without a fault schedule, a non-plain honest label marks the faulted agent.
        self.assertEqual(run.faulted_honest_agents(), ["a"])
        meta = json.loads((directory / "run.json").read_text())
        meta["outcome"] = "maybe"
        (directory / "run.json").write_text(json.dumps(meta))
        self.assertEqual(load_run(directory).outcome, INCOMPLETE)

    def test_incomplete_from_run_json_keeps_reason_and_skips_events(self):
        directory = Path(tempfile.mkdtemp())
        synth.write_run(directory, [synth.start(0)], outcome="INCOMPLETE", reason="harness_failure: nats crashed")
        run = load_run(directory)
        self.assertEqual((run.outcome, run.incomplete_reason, run.events), (INCOMPLETE, "harness_failure: nats crashed", None))

    def test_discover_runs(self):
        root = Path(tempfile.mkdtemp())
        for name in ("r1", "nested/r2"):
            synth.write_run(root / name, [synth.start(0)])
        self.assertEqual(sorted(r.run_id for r in discover_runs(root)), ["r1", "r2"])

    def test_duplicate_run_id_fails_loudly_with_both_paths(self):
        """The same batch unpacked twice: two directories, one run_id."""
        root = Path(tempfile.mkdtemp())
        first = synth.write_run(root / "batch" / "run-07", [synth.start(0), synth.final(1)], run_id="C03-r07")
        second = synth.write_run(root / "batch-copy" / "run-07", [synth.start(0), synth.final(1)], run_id="C03-r07")
        synth.write_run(root / "batch" / "run-08", [synth.start(0), synth.final(1)], run_id="C03-r08")
        with self.assertRaises(DuplicateRunIdError) as caught:
            discover_runs(root)
        message = str(caught.exception)
        self.assertIn("C03-r07", message)
        self.assertIn(str(first), message)
        self.assertIn(str(second), message)
        self.assertNotIn("C03-r08", message)

    def test_duplicate_run_id_cli_exits_non_zero(self):
        import contextlib
        import io
        import analyze
        root = Path(tempfile.mkdtemp())
        for name in ("a", "b"):
            synth.write_run(root / name, [synth.start(0), synth.final(1)], run_id="same")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = analyze.main([str(root), "-o", str(Path(tempfile.mkdtemp()))])
        self.assertEqual(code, 3)
        self.assertIn("duplicate run_id", err.getvalue())

    def test_pass_without_verified_final_is_incomplete_but_fail_is_kept(self):
        root = Path(tempfile.mkdtemp())
        synth.write_run(root / "p", [synth.start(0), synth.event("final", 1, status="failed")], outcome="PASS")
        synth.write_run(root / "f", [synth.start(0)], outcome="FAIL")
        runs = {r.run_id: r for r in discover_runs(root)}
        self.assertEqual(runs["p"].outcome, INCOMPLETE)
        self.assertTrue(runs["p"].incomplete_reason.startswith(EVIDENCE_ERROR_PREFIX))
        self.assertEqual(runs["f"].outcome, "FAIL")


class FormalBudgetTest(unittest.TestCase):
    """Formal data: run.json budget_seconds must equal formal_budget_seconds."""

    def _write(self, root, name, budget, outcome="PASS"):
        return synth.write_run(root / name, [synth.start(0), synth.assignment(0.5, "a", [("a", 1, 1)])] + ([synth.final(1)] if outcome == "PASS" else []),
                               run_id=name, budget=budget, outcome=outcome, ground_truth={"a": "honest"})

    def test_match_mismatch_missing(self):
        root = Path(tempfile.mkdtemp())
        self._write(root, "match", 60)
        self._write(root, "match-fail", 60, outcome="FAIL")
        self._write(root, "mismatch", 120)
        self._write(root, "missing", None)
        runs = {r.run_id: r for r in discover_runs(root, formal_budget_seconds=60)}
        self.assertEqual((runs["match"].outcome, runs["match"].budget_seconds), ("PASS", 60.0))
        self.assertEqual((runs["match-fail"].outcome, runs["match-fail"].budget_seconds), ("FAIL", 60.0))
        for name in ("mismatch", "missing"):
            self.assertEqual(runs[name].outcome, INCOMPLETE)
            self.assertTrue(runs[name].incomplete_reason.startswith("evidence_error:budget_mismatch"), runs[name].incomplete_reason)
        self.assertIn("budget_seconds=120", runs["mismatch"].incomplete_reason)
        # without enforcement (library default) the old rules apply
        loose = {r.run_id: r for r in discover_runs(root)}
        self.assertEqual(loose["mismatch"].outcome, "PASS")
        self.assertIn("budget_seconds missing", loose["missing"].incomplete_reason)

    def test_historical_mode_is_exempt(self):
        root = Path(tempfile.mkdtemp())
        self._write(root, "r", 120)
        self.assertEqual(load_run(root / "r", historical=True, formal_budget_seconds=60).outcome, "PASS")
        self.assertEqual(discover_runs(root, historical=True, formal_budget_seconds=60)[0].outcome, "PASS")

    def test_cli_enforces_config_budget_and_counts_it(self):
        import contextlib
        import io
        import analyze
        root = Path(tempfile.mkdtemp())
        self._write(root, "ok", 60)
        self._write(root, "bad", 120)
        out = Path(tempfile.mkdtemp())
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(analyze.main([str(root), "-o", str(out)]), 0)
        saved = json.loads((out / "results.json").read_text())
        self.assertEqual((saved["runs_valid"], saved["runs_incomplete"], saved["budget_mismatches"], saved["evidence_errors"]), (1, 1, 1, 1))
        self.assertIn("1 budget_mismatch", (out / "results.md").read_text().splitlines()[2])
        # --stage5-historical: no budget check
        out2 = Path(tempfile.mkdtemp())
        with contextlib.redirect_stdout(io.StringIO()):
            analyze.main([str(root), "-o", str(out2), "--stage5-historical"])
        self.assertEqual(json.loads((out2 / "results.json").read_text())["runs_incomplete"], 0)

    def test_h2b_fail_enters_at_the_runs_own_budget(self):
        from trustan import hypotheses
        root = Path(tempfile.mkdtemp())
        config = hypotheses.load_config(Path(__file__).resolve().parents[1] / "hypotheses.json")
        self.assertEqual(config["formal_budget_seconds"], 60)
        events = lambda final: [synth.start(0), synth.assignment(0.5, "t", [("t", 1, 1), ("n", 1, 1)])] + ([synth.final(10.5)] if final else [])
        truth = {"t": "intermittently_unavailable", "n": "honest"}
        synth.write_run(root / "a", events(True), run_id="a", mode="dual-trust-adaptive", scenario="temporary-timeout-recovery", budget=60, ground_truth=truth)
        synth.write_run(root / "b", events(False), run_id="b", mode="verification-driven-fixed", scenario="temporary-timeout-recovery", budget=60,
                        outcome="FAIL", failure_reason="budget_exceeded", ground_truth=truth)
        evaluation = hypotheses.evaluate(config, discover_runs(root, formal_budget_seconds=config["formal_budget_seconds"]))
        h2b = {r["id"]: r for r in evaluation["results"]}["H2b"]
        self.assertEqual((h2b["values_a"], h2b["values_b"], h2b["fail_at_budget_b"]), ([10.0], [60.0], 1))


class HelpersTest(unittest.TestCase):
    def test_variant_and_labels(self):
        self.assertEqual(variant_from_config("dual-trust-adaptive", ""), "full")
        self.assertEqual(variant_from_config("verification-driven-fixed", "config/ablation.fixed-threshold.json"), "full")
        self.assertEqual(variant_from_config("dual-trust-adaptive", "config/ablation.no-ewma.json"), "no-ewma")
        self.assertEqual(variant_from_config("dual-trust-adaptive", "config/scheduler.example.json"), "full")
        self.assertEqual(normalize_label(" On-Off-Malicious "), "on_off_malicious")


if __name__ == "__main__":
    unittest.main()
