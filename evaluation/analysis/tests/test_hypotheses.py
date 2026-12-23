import copy
import json
import tempfile
import unittest
from pathlib import Path

from tests import synth
from trustan import hypotheses, report, stats
from trustan.runs import discover_runs

CONFIG = Path(__file__).resolve().parents[1] / "hypotheses.json"


def malicious_run(root, i, mode, identified=True, integrity=True, honest_quarantined=False, repetition=None):
    """The malicious agent's first security failure (hash mismatch) is at
    1.5 s, its quarantined transition at 3 s."""
    events = [synth.start(0), synth.assignment(1, "evil", [("evil", 1, 1), ("good", 1, 1)]),
              synth.result(1.5, "evil", "rejected", "hash_mismatch")]
    if identified:
        events += [synth.transition(2, "evil", "healthy", "deprioritized", s=0.5), synth.transition(3, "evil", "deprioritized", "quarantined", s=0.2)]
    if honest_quarantined:
        events.append(synth.transition(3.5, "good", "healthy", "quarantined"))
    events += [synth.assignment(4, "good", [("evil", 0.2, 1), ("good", 1, 1)]), synth.final(5)]
    synth.write_run(root / f"mal-{mode}-{i}", events, mode=mode, scenario="persistent-malicious",
                    ground_truth={"evil": "persistently_malicious", "good": "honest"}, run_id=f"mal-{mode}-{i}",
                    repetition=i if repetition is None else repetition,
                    **({} if integrity is None else {"received_matches_source": integrity}))


def fault_run(root, i, mode, variant, completion, min_o, deprio, back=None, honest_s=1.0, quarantined=False, outcome="PASS",
              scenario="temporary-timeout-recovery", budget=120, lost_first=False, pair=False):
    """deprio: assignment rounds in which t's candidate state is
    deprioritized. Each also comes with a transition pair, which the metric
    must ignore. The default scenario is the harness spelling, mapped to
    temporary-timeout-and-recovery. pair: a second faulted honest agent u
    (shared-network scenario), deprioritized in the same rounds, with min O
    0.1 above t's and re-included together with t."""
    second = [("u", 1, min_o + 0.1)] if pair else []
    # t's first task (chunk 1): answered, or, with lost_first, never
    # answered and timed out after one lease (first-task loss, events source).
    events = [synth.start(0), synth.assignment(0.5, "t", [("t", 1, 1), ("n", 1, 1)], chunk_index=1, attempt=1),
              synth.assignment(3, "n", [("t", honest_s, min_o), ("n", 1, 1)] + second, penalty=2, chunk_index=2, attempt=1)]
    events.append(synth.timeout(2.5, "t", chunk_index=1, attempt=1) if lost_first else synth.result(1.0, "t", chunk_index=1, attempt=1))
    t = 3.1
    for _ in range(deprio):
        events += [synth.transition(t, "t", "healthy", "deprioritized"), synth.transition(t + 0.01, "t", "deprioritized", "healthy"),
                   synth.transition(t + 0.02, "t", "healthy", "deprioritized"),
                   synth.assignment(t + 0.05, "n", [("t", 1, min_o, "deprioritized"), ("n", 1, 1)] + [("u", 1, min_o + 0.1, "deprioritized")] * pair)]
        t += 0.2
    if quarantined:
        events.append(synth.transition(t, "t", "deprioritized", "quarantined"))
    events.append(synth.timeout(2.6, "t", chunk_index=7, attempt=1))
    if back is not None:
        events.append(synth.result(6 + back, "t"))
        if pair:
            events.append(synth.result(6 + back, "u"))
    if completion is not None:
        events.append(synth.final(completion))
    truth = {"t": "intermittently_unavailable", "n": "honest"}
    if pair:
        truth["u"] = "intermittently_unavailable"
    synth.write_run(root / f"f-{scenario}-{mode}-{variant}-{i}", events, mode=mode, scenario=scenario, variant=variant,
                    ground_truth=truth, fault=(["t", "u"] if pair else ["t"], 2.0, 6.0),
                    run_id=f"f-{scenario}-{mode}-{variant}-{i}", outcome=outcome, budget=budget)


ABLATION = "no-shared-network-awareness"
SHARED = "shared-network-malicious-control"  # harness spelling of the H3b scenario


def build_dataset(root: Path):
    for i in range(20):
        malicious_run(root, i, "dual-trust-adaptive")
        malicious_run(root, i, "verification-driven-fixed")
        # H2b / H3a (single-fault scenario): Dual-Trust faster than fixed;
        # the three slowest Dual-Trust runs lost their first task.
        fault_run(root, i, "dual-trust-adaptive", "full", completion=10 + i * 0.05, min_o=0.6 + i * 0.005, deprio=0, back=1 + i * 0.01, lost_first=i >= 17)
        fault_run(root, i, "verification-driven-fixed", "full", completion=14 + i * 0.05, min_o=0.9, deprio=0, back=1)
        # H3b / re-inclusion (shared-network scenario, two faulted agents):
        # full: higher min O, no deprioritized round, always back, two runs
        # with a first-task loss; ablation: lower min O, 1 deprioritized
        # round per faulted agent (2 per run), often never back.
        fault_run(root, i, "dual-trust-adaptive", "full", completion=10, min_o=0.6 + i * 0.005, deprio=0, back=1 + i * 0.01,
                  scenario=SHARED, pair=True, lost_first=i >= 18)
        fault_run(root, i, "dual-trust-adaptive", ABLATION, completion=11, min_o=0.3 + i * 0.005, deprio=1, back=(2.0 if i < 5 else None),
                  scenario=SHARED, pair=True)
    # A FAIL run (valid data, never verified; enters H2b at its 120 s
    # budget) and an INCOMPLETE run (excluded, counted).
    fault_run(root, 99, "verification-driven-fixed", "full", completion=None, min_o=0.9, deprio=0, back=None, outcome="FAIL")
    # Another fault scenario: never pooled into H2b.
    fault_run(root, 98, "verification-driven-fixed", "full", completion=500, min_o=0.9, deprio=0, back=1, scenario="slow-honest")
    synth.write_run(root / "broken", [synth.start(0)], outcome="INCOMPLETE", reason="teardown_failure", run_id="broken",
                    mode="dual-trust-adaptive", scenario="temporary-timeout-recovery")


class EndToEndHypothesesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(tempfile.mkdtemp())
        build_dataset(cls.root)
        cls.config = hypotheses.load_config(CONFIG)
        cls.evaluation = hypotheses.evaluate(cls.config, discover_runs(cls.root))
        cls.by_id = {r["id"]: r for r in cls.evaluation["results"]}

    def test_run_accounting(self):
        e = self.evaluation
        self.assertEqual((e["runs_total"], e["runs_valid"], e["runs_fail"], e["runs_incomplete"]), (123, 122, 1, 1))
        self.assertEqual(e["incomplete"][0]["reason"], "teardown_failure")

    def test_h1_per_mode(self):
        for mode in ("dual-trust-adaptive", "verification-driven-fixed"):
            h1 = self.by_id[f"H1[{mode}]"]
            self.assertEqual((h1["successes"], h1["trials"], h1["meets_target"]), (20, 20, True))
            self.assertAlmostEqual(h1["proportion"]["ci_low"], 0.8315665, places=6)
            self.assertNotIn("p_value", h1)
        # no verification-only / performance-only runs in the dataset
        self.assertEqual((self.by_id["H1[verification-only]"]["selected"], self.by_id["H1[verification-only]"]["trials"]), (0, 0))
        control = self.by_id["H1-negative-control[performance-only]"]
        self.assertFalse(control["counts_toward_hypothesis"])

    def test_h1_requires_integrity_and_isolation_f1(self):
        root = Path(tempfile.mkdtemp())
        for i in range(3):
            malicious_run(root, i, "verification-only")
        malicious_run(root, 3, "verification-only", integrity=False)          # integrity failure: kept, H1 fails
        malicious_run(root, 4, "verification-only", honest_quarantined=True)  # FPR > 0: F1 < 1
        malicious_run(root, 5, "verification-only", identified=False)         # malicious not isolated
        malicious_run(root, 6, "verification-only", integrity=None)           # integrity not recorded
        h1 = {r["id"]: r for r in hypotheses.evaluate(self.config, discover_runs(root))["results"]}["H1[verification-only]"]
        self.assertEqual((h1["selected"], h1["successes"], h1["trials"], h1["all_hold"]), (7, 3, 6, False))
        self.assertEqual(h1["integrity_failures"], ["mal-verification-only-3"])
        self.assertEqual(h1["not_evaluable"], {"output integrity not recorded (run.json received_matches_source)": 1})
        self.assertFalse(h1["meets_target"])

    def test_h1_descriptive_latency_and_replicate_conflicts(self):
        root = Path(tempfile.mkdtemp())
        malicious_run(root, 0, "performance-only")
        malicious_run(root, 1, "performance-only", identified=False)
        malicious_run(root, 2, "performance-only", repetition=1)  # a second run of repetition 1
        evaluation = hypotheses.evaluate(self.config, discover_runs(root))
        d = {r["id"]: r for r in evaluation["results"]}["H1-descriptive"]["by_mode"]["performance-only"]
        self.assertEqual(d["security_failure_to_quarantine_seconds"], [1.5, 1.5])  # 3 s - 1.5 s
        self.assertEqual(d["malicious_never_quarantined"], 1)
        self.assertAlmostEqual(d["completion_seconds_median"], 4.0, places=6)  # first assignment 1 s, final 5 s
        conflicts = evaluation["replicate_conflicts"]
        self.assertEqual([(c["repetition"], sorted(c["run_ids"])) for c in conflicts], [(1, ["mal-performance-only-1", "mal-performance-only-2"])])

    def test_h2a_per_mode_and_s_drop_evidence(self):
        for mode in ("dual-trust-adaptive", "verification-driven-fixed"):
            h2a = self.by_id[f"H2a[{mode}]"]
            # fixed: 20 PASS runs plus the FAIL run, which is valid data and also holds
            self.assertEqual((h2a["successes"], h2a["trials"]), (20, 20) if mode == "dual-trust-adaptive" else (21, 21))
        root = Path(tempfile.mkdtemp())
        fault_run(root, 0, "dual-trust-adaptive", "full", completion=10, min_o=0.5, deprio=0, back=1, honest_s=0.7)
        directory = root / "f-temporary-timeout-recovery-dual-trust-adaptive-full-0"
        with (directory / "events.jsonl").open("a") as handle:
            import json as _json
            handle.write(_json.dumps(synth.result(2.8, "t", "rejected", "invalid_hmac")) + "\n")
        fault_run(root, 1, "dual-trust-adaptive", "full", completion=10, min_o=0.5, deprio=0, back=1)
        h2a = {r["id"]: r for r in hypotheses.evaluate(self.config, discover_runs(root))["results"]}["H2a[dual-trust-adaptive]"]
        self.assertEqual((h2a["successes"], h2a["trials"], h2a["meets_target"]), (1, 2, False))
        self.assertEqual(h2a["s_drop_evidence"], {"metadata_mismatch": 1})

    def test_h2a_delta_s_not_computable_is_reported_not_substituted(self):
        root = Path(tempfile.mkdtemp())
        # the faulted agent never appears in a candidate list: no S at all
        events = [synth.start(0), synth.assignment(1, "n", [("n", 1, 1)]), synth.final(3)]
        synth.write_run(root / "r", events, mode="verification-only", scenario="temporary-timeout-recovery",
                        ground_truth={"t": "intermittently_unavailable", "n": "honest"}, fault=(["t"], 1.0, 2.0))
        h2a = {r["id"]: r for r in hypotheses.evaluate(self.config, discover_runs(root))["results"]}["H2a[verification-only]"]
        self.assertEqual((h2a["trials"], h2a["not_applicable"]), (0, 1))
        self.assertIn("ΔS not computable", next(iter(h2a["not_evaluable"])))

    def test_h3a_isolation_delta_s_and_prerequisite(self):
        root = Path(tempfile.mkdtemp())

        def run(i, degraded=True, honest_quarantined=False, s_drop=False):
            cand = lambda s_t=1.0: [("t", s_t, 0.6), ("u", 1, 0.7), ("m", 1, 1), ("n", 1, 1)]
            trace = synth.assignment(1, "n", cand())
            trace["metrics"]["causal_trace"]["shared_network_degraded"] = degraded
            events = [synth.start(0), synth.assignment(0.5, "n", cand()), trace,
                      synth.assignment(2, "n", cand(0.6 if s_drop else 1.0)),
                      synth.transition(2.5, "m", "healthy", "quarantined")]
            if honest_quarantined:
                events.append(synth.transition(2.6, "n", "healthy", "quarantined"))
            events.append(synth.final(4))
            synth.write_run(root / f"r{i}", events, mode="dual-trust-adaptive", scenario=SHARED, variant="full",
                            ground_truth={"t": "intermittently_unavailable", "u": "intermittently_unavailable", "m": "on_off_malicious", "n": "honest"},
                            fault=(["t", "u"], 0.8, 7.0), run_id=f"r{i}", repetition=i)

        run(0); run(1); run(2, degraded=False); run(3, honest_quarantined=True); run(4, s_drop=True)
        evaluation = hypotheses.evaluate(self.config, discover_runs(root))
        h3a = {r["id"]: r for r in evaluation["results"]}["H3a"]
        self.assertEqual((h3a["successes"], h3a["trials"]), (3, 5))  # r3 FPR > 0, r4 ΔS > 0
        pre = h3a["prerequisite_shared_network"]
        self.assertEqual((pre["triggered"], pre["not_triggered"]), (4, ["r2"]))  # r2 stays valid (it passes)
        # Clause by clause: k / n with a Clopper-Pearson interval each.
        clauses = {c["clause"]: c for c in h3a["clauses"]}
        self.assertEqual([c["clause"] for c in h3a["clauses"]],
                         ["f1_malicious_quarantined", "fpr_zero_no_honest_quarantined", "faulted_delta_s_zero", "prerequisite_shared_network_degraded"])
        self.assertEqual((clauses["f1_malicious_quarantined"]["holds"], clauses["f1_malicious_quarantined"]["evaluable"]), (5, 5))
        self.assertEqual((clauses["fpr_zero_no_honest_quarantined"]["holds"], clauses["fpr_zero_no_honest_quarantined"]["failed_runs"]), (4, ["r3"]))
        self.assertEqual((clauses["faulted_delta_s_zero"]["holds"], clauses["faulted_delta_s_zero"]["failed_runs"]), (4, ["r4"]))
        self.assertEqual((clauses["prerequisite_shared_network_degraded"]["holds"], clauses["prerequisite_shared_network_degraded"]["evaluable"]), (4, 5))
        self.assertAlmostEqual(clauses["fpr_zero_no_honest_quarantined"]["proportion"]["ci_low"], stats.clopper_pearson(4, 5).ci_low)
        self.assertEqual(clauses["f1_malicious_quarantined"]["proportion"]["ci_high"], 1.0)
        out = Path(tempfile.mkdtemp())
        report.write(evaluation, out)
        text = (out / "results.md").read_text()
        self.assertIn("H3a clause by clause", text)
        self.assertIn("| FPR = 0: no honest agent quarantined | 4/5 |", text)
        self.assertIn("| ΔS = 0 for both faulted honest agents | 4/5 |", text)

    def test_h3a_f1_clause_accepts_a_quarantine_event(self):
        """The on-off agent counts as quarantined with only a "quarantine"
        event (no agent_state_transition), and with only a transition."""
        root = Path(tempfile.mkdtemp())
        for i, form in enumerate(("event", "transition", "none")):
            cand = [("t", 1, 0.6), ("u", 1, 0.7), ("m", 1, 1), ("n", 1, 1)]
            events = [synth.start(0), synth.assignment(0.5, "n", cand), synth.assignment(2, "n", cand)]
            if form == "event":
                events.append(synth.quarantine(2.5, "m", 8))
            elif form == "transition":
                events.append(synth.transition(2.5, "m", "deprioritized", "quarantined"))
            events.append(synth.final(4))
            synth.write_run(root / f"r{i}", events, mode="dual-trust-adaptive", scenario=SHARED, variant="full", run_id=f"r{i}", repetition=i,
                            ground_truth={"t": "intermittently_unavailable", "u": "intermittently_unavailable", "m": "on_off_malicious", "n": "honest"},
                            fault=(["t", "u"], 0.8, 7.0))
        h3a = {r["id"]: r for r in hypotheses.evaluate(self.config, discover_runs(root))["results"]}["H3a"]
        f1 = {c["clause"]: c for c in h3a["clauses"]}["f1_malicious_quarantined"]
        self.assertEqual((f1["holds"], f1["evaluable"], f1["failed_runs"]), (2, 3, ["r2"]))
        self.assertEqual((h3a["successes"], h3a["trials"]), (2, 3))

    def test_h2b_fail_enters_at_budget_single_scenario(self):
        h2b = self.by_id["H2b"]
        # 20 PASS + the FAIL run at the 120 s budget; the slow-honest run is not pooled.
        self.assertEqual((h2b["n_a"], h2b["n_b"], h2b["fail_at_budget_b"], h2b["excluded_b"]), (20, 21, 1, []))
        self.assertIn(120.0, h2b["values_b"])
        self.assertNotIn(500.0, h2b["values_b"])
        # complete separation: no permutation is as extreme, p = 1 / (R + 1)
        self.assertAlmostEqual(h2b["p_value"], 1 / 100_001)
        self.assertEqual(h2b["mwu"], {"method": "permutation", "resamples": 100_000, "seed": 24018566})
        # Completion time runs from the first assignment (t = 0.5 s in every
        # synthetic run): medians a 9.975, b 14.0 (11th of 21 values; the
        # FAIL run enters at the 120 s budget, which is not shifted).
        self.assertAlmostEqual(h2b["median_difference"]["estimate"], 9.975 - 14.0, places=6)
        self.assertAlmostEqual(h2b["engineering_threshold_value"], 0.1 * 14.0)
        self.assertTrue(h2b["engineering_meaningful"])
        self.assertTrue(h2b["holm"]["reject"])

    def test_h2b_sensitivity_excludes_fail_runs(self):
        sens = {s["name"]: s for s in self.by_id["H2b"]["sensitivity"]}["exclude_fail"]
        self.assertEqual((sens["n_a"], sens["n_b"], sens["removed_a"], sens["removed_b"]), (20, 20, 0, 1))
        self.assertNotIn(120.0, sens["values_b"])
        self.assertAlmostEqual(sens["median_difference"]["estimate"], -4.0, places=6)
        self.assertEqual(self.evaluation["holm_family"], ["H2b", "H3b-deprioritized", "H3b-minO"])

    def test_h2b_sensitivity_excludes_first_task_loss_but_primary_keeps_them(self):
        h2b = self.by_id["H2b"]
        self.assertEqual(h2b["n_a"], 20)  # included in the primary test
        sens = {s["name"]: s for s in h2b["sensitivity"]}["exclude_first_task_lost"]
        self.assertEqual((sens["n_a"], sens["n_b"], sens["removed_a"], sens["removed_b"]), (17, 21, 3, 0))
        self.assertAlmostEqual(sens["median_a"], 9.9, places=6)  # i = 0..16
        dq = self.evaluation["data_quality"]
        self.assertEqual(dq["first_task_lost_runs"], 5)  # 3 single-fault + 2 shared-network
        self.assertEqual(dq["policy"]["first_task_lost"], "include")

    def test_run_budget_is_used_and_required(self):
        root = Path(tempfile.mkdtemp())
        fault_run(root, 0, "dual-trust-adaptive", "full", completion=10, min_o=0.6, deprio=0, back=1)
        fault_run(root, 1, "verification-driven-fixed", "full", completion=None, min_o=0.9, deprio=0, outcome="FAIL", budget=300)
        h2b = {r["id"]: r for r in hypotheses.evaluate(self.config, discover_runs(root))["results"]}["H2b"]
        self.assertEqual(h2b["values_b"], [300.0])
        # a run.json without budget_seconds is INCOMPLETE (orchestration problem)
        root2 = Path(tempfile.mkdtemp())
        fault_run(root2, 1, "verification-driven-fixed", "full", completion=None, min_o=0.9, deprio=0, outcome="FAIL", budget=None)
        evaluation = hypotheses.evaluate(self.config, discover_runs(root2))
        self.assertEqual(evaluation["runs_incomplete"], 1)
        self.assertIn("budget_seconds missing", evaluation["incomplete"][0]["reason"])

    def test_h3b_uses_only_the_shared_network_scenario(self):
        o, d = self.by_id["H3b-minO"], self.by_id["H3b-deprioritized"]
        # 20 + 20 shared-network runs; the 20 single-fault Dual-Trust runs are not used.
        self.assertEqual((o["n_a"], o["n_b"], d["n_a"], d["n_b"]), (20, 20, 20, 20))
        self.assertEqual(o["runs"]["scenario"], ["shared-network-fault-with-malicious-control"])
        # Run-level value: mean of the two faulted agents' lowest O (t, and u 0.1 higher).
        self.assertEqual(o["metric"], "faulted_honest_mean_min_o")
        self.assertAlmostEqual(o["median_a"], 0.6975, places=6)

    def test_h3b_min_o_by_failure_order_is_descriptive(self):
        o = self.by_id["H3b-minO"]
        order = o["fail_order_min_o"]["a"]
        # synthetic faulted agents have no window timeouts: nobody is ordered
        self.assertEqual((order["first_to_fail"]["n"], order["second_to_fail"]["n"], order["not_failed"]["n"]), (0, 0, 40))
        self.assertNotIn("fail_order_min_o", self.by_id["H2b"])

    def test_h3b_sensitivity_without_first_task_loss(self):
        for hid in ("H3b-minO", "H3b-deprioritized"):
            r = self.by_id[hid]
            sens = {s["name"]: s for s in r["sensitivity"]}
            self.assertEqual(set(sens), {"exclude_first_task_lost", "exclude_fail"})
            v = sens["exclude_first_task_lost"]
            self.assertEqual((v["n_a"], v["n_b"], v["removed_a"], v["removed_b"]), (18, 20, 2, 0))
        self.assertEqual(self.evaluation["holm_family"], ["H2b", "H3b-deprioritized", "H3b-minO"])

    def test_h3b_counts_fail_runs_with_a_sensitivity_without_them(self):
        root = Path(tempfile.mkdtemp())
        for i in range(3):
            fault_run(root, i, "dual-trust-adaptive", "full", completion=10, min_o=0.8, deprio=0, back=1, scenario=SHARED, pair=True)
            fault_run(root, i, "dual-trust-adaptive", ABLATION, completion=10, min_o=0.2, deprio=3, back=1, scenario=SHARED, pair=True)
        # A FAIL full run: trust metrics still come from its traces.
        fault_run(root, 9, "dual-trust-adaptive", "full", completion=None, min_o=0.5, deprio=1, back=1, scenario=SHARED, pair=True,
                  outcome="FAIL")
        results = {r["id"]: r for r in hypotheses.evaluate(self.config, discover_runs(root))["results"]}
        for hid in ("H3b-minO", "H3b-deprioritized"):
            r = results[hid]
            sens = {v["name"]: v for v in r["sensitivity"]}["exclude_fail"]
            self.assertEqual((r["n_a"], sens["n_a"], sens["removed_a"], sens["removed_b"]), (4, 3, 1, 0))
        # run-level means (t, u = t + 0.1): 0.85, 0.85, 0.85 and 0.55 for the FAIL run
        self.assertIn(0.55, [round(v, 6) for v in results["H3b-minO"]["values_a"]])
        self.assertAlmostEqual(results["H3b-minO"]["median_a"], 0.85, places=6)

    def test_failure_sub_reasons_are_reported_per_version(self):
        import json as _json
        root = Path(tempfile.mkdtemp())
        events = [synth.start(0), synth.assignment(1, "a", [("a", 1, 1)], chunk_index=5, attempt=3),
                  synth.timeout(3, "a", chunk_index=5, attempt=3),
                  synth.result(4, "a", "ignored", "stale result ignored: chunk=5 result_attempt=3 current_attempt=3 state=failed", chunk_index=5, attempt=3)]
        for i, (variant, outcome, reason) in enumerate([("full", "FAIL", "coordinator_invariant_late_redelivery"), ("full", "PASS", ""), (ABLATION, "PASS", "")]):
            directory = synth.write_run(root / f"r{i}", events + ([synth.final(5)] if outcome == "PASS" else []), mode="dual-trust-adaptive",
                                        scenario=SHARED, variant=variant, outcome=outcome, ground_truth={"a": "honest"},
                                        failure_reason=reason, received_matches_source=True)
            chunks = {"5": {"State": "failed" if i == 0 else "completed"}}
            (directory / "checkpoint.json").write_text(_json.dumps({"state": {"MaxAttemptFailures": 1 if i == 0 else 0, "Chunks": chunks}}))
        evaluation = hypotheses.evaluate(self.config, discover_runs(root))
        groups = {g["variant"]: g for g in evaluation["failures"]}
        full = groups["full"]
        self.assertEqual((full["runs"], full["fail"], full["failure_reasons"]), (2, 1, {"coordinator_invariant_late_redelivery": 1}))
        # the late result counts only where the chunk ended failed
        self.assertEqual((full["runs_with_exhausted_chunk"], full["exhausted_chunks"], full["runs_with_late_result_for_failed_chunk"]), (1, 1, 1))
        self.assertEqual((full["output_mismatch_runs"], full["output_checked_runs"]), (0, 2))
        self.assertEqual((groups[ABLATION]["fail"], groups[ABLATION]["exhausted_chunks"]), (0, 0))
        out = Path(tempfile.mkdtemp())
        report.write(evaluation, out)
        text = (out / "results.md").read_text()
        self.assertIn("Failures and retry exhaustion", text)
        self.assertIn("coordinator_invariant_late_redelivery: 1/2", text)
        header = (out / "runs.csv").read_text().splitlines()[0]
        self.assertIn("failure_reason", header)
        self.assertIn("max_attempt_failures", header)

    def test_manipulation_check_is_ablation_only_and_never_excludes(self):
        root = Path(tempfile.mkdtemp())

        def shared(i, variant, timeouts, window=(2.0, 8.2)):
            """timeouts: window timeouts of (t, u); tasks assigned inside the window."""
            events = [synth.start(0), synth.assignment(0.5, "n", [("t", 1, 0.5), ("u", 1, 0.5), ("n", 1, 1)], chunk_index=900, attempt=1)]
            chunk = 0
            for agent, count in zip(("t", "u"), timeouts):
                for k in range(count):
                    chunk += 1
                    when = window[0] + 0.1 + k * 0.5 + (0.05 if agent == "u" else 0)
                    events += [synth.assignment(when, agent, [("t", 1, 0.5), ("u", 1, 0.5)], chunk_index=chunk, attempt=1),
                               synth.timeout(when + 2, agent, chunk_index=chunk, attempt=1)]
            events.sort(key=lambda e: e["timestamp"])
            events.append(synth.final(20))
            synth.write_run(root / f"{variant}-{i}", events, mode="dual-trust-adaptive", scenario=SHARED, variant=variant,
                            ground_truth={"t": "intermittently_unavailable", "u": "intermittently_unavailable", "n": "honest"},
                            fault=(["t", "u"], window[0], window[1]), run_id=f"{variant}-{i}")

        shared(0, ABLATION, (6, 6))
        shared(1, ABLATION, (6, 2))                       # below the reference
        shared(2, "full", (4, 2))                         # protected agent: descriptive only
        shared(3, "full", (4, 4), window=(2.0, 6.0))      # 4 s window: schedule error
        evaluation = hypotheses.evaluate(self.config, discover_runs(root))
        fs = evaluation["fault_schedule"]
        check = fs["manipulation_check"]
        self.assertEqual((check["passing"], check["total"], check["below"]), (1, 2, [f"{ABLATION}-1"]))
        self.assertEqual(sorted(r["run_id"] for r in fs["descriptive"]), ["full-2", "full-3"])
        self.assertEqual(fs["design"]["violations"], ["full-3"])
        # nobody is excluded: all four runs enter H3b
        h3b = {r["id"]: r for r in evaluation["results"]}["H3b-minO"]
        self.assertEqual((h3b["n_a"], h3b["n_b"]), (2, 2))
        out = Path(tempfile.mkdtemp())
        report.write(evaluation, out)
        text = (out / "results.md").read_text()
        self.assertIn("🔴 **Manipulation check (ablation only)", text)
        self.assertIn("schedule error in: full-3", text)

    def test_repeat3_is_an_exploratory_control_only(self):
        root = Path(tempfile.mkdtemp())
        for i, (mode, quarantined) in enumerate([("dual-trust-adaptive-repeat3", True), ("dual-trust-adaptive-repeat3", True),
                                                 ("dual-trust-adaptive", False)]):
            events = [synth.start(0), synth.assignment(0.5, "n", [("t", 1, 0.6), ("u", 1, 0.7), ("m", 1, 1), ("n", 1, 1)]),
                      synth.result(1.0, "m", "rejected", "hash_mismatch")]
            if quarantined:
                events.append(synth.transition(1.8, "m", "deprioritized", "quarantined"))
            events.append(synth.final(5 + i))
            synth.write_run(root / f"r{i}", events, mode=mode, scenario=SHARED, variant="full", run_id=f"r{i}", repetition=i,
                            ground_truth={"t": "intermittently_unavailable", "u": "intermittently_unavailable", "m": "on_off_malicious", "n": "honest"},
                            fault=(["t", "u"], 0.8, 7.0))
        evaluation = hypotheses.evaluate(self.config, discover_runs(root))
        by_id = {r["id"]: r for r in evaluation["results"]}
        x = by_id["X-repeat3-shared"]["by_mode"]
        self.assertEqual((x["dual-trust-adaptive-repeat3"]["malicious_quarantined"], x["dual-trust-adaptive-repeat3"]["malicious_agent_runs"]), (2, 2))
        self.assertAlmostEqual(x["dual-trust-adaptive-repeat3"]["security_failure_to_quarantine_seconds"][0], 0.8, places=6)
        self.assertEqual(x["dual-trust-adaptive"]["malicious_quarantine_rate"], 0.0)
        # never part of H3a, H3b or the Holm family
        self.assertEqual(by_id["H3a"]["selected"], 1)
        self.assertEqual((by_id["H3b-minO"]["n_a"], by_id["H3b-minO"]["n_b"]), (1, 0))
        self.assertEqual(evaluation["holm_family"], ["H2b", "H3b-deprioritized", "H3b-minO"])

    def test_h3b_family_and_thresholds(self):
        o, d = self.by_id["H3b-minO"], self.by_id["H3b-deprioritized"]
        self.assertAlmostEqual(o["median_difference"]["estimate"], 0.3, places=6)
        self.assertTrue(o["engineering_meaningful"])
        self.assertEqual((o["b"], d["b"]), ({"variant": ABLATION}, {"variant": ABLATION}))
        self.assertEqual(d["metric"], "faulted_honest_deprioritized_rounds")
        # Rounds summed over the two faulted agents (1 + 1), not transitions
        # (each ablation run also has 2 transitions into deprioritized).
        self.assertEqual((d["median_a"], d["median_b"]), (0.0, 2.0))
        self.assertEqual(d["engineering_threshold_value"], 1.0)
        self.assertTrue(d["engineering_meaningful"])
        self.assertEqual(d["median_difference"]["seed"], 24018566)
        self.assertEqual(self.evaluation["holm_family"], ["H2b", "H3b-deprioritized", "H3b-minO"])
        ps = sorted(r["p_value"] for r in self.evaluation["results"] if r.get("family") == "confirmatory")
        self.assertAlmostEqual(min(r["holm"]["p_holm"] for r in self.evaluation["results"] if r.get("family") == "confirmatory"), 3 * ps[0])

    def test_reinclusion_is_a_secondary_h2b_metric_on_the_single_fault_scenario(self):
        r = self.by_id["H2b-reinclusion"]
        a, b = r["groups"]["a"], r["groups"]["b"]
        # Dual-Trust vs fixed, temporary-timeout-and-recovery; the FAIL fixed run is censored.
        self.assertEqual((a["reincluded"], a["censored"], b["reincluded"], b["censored"]), (20, 0, 20, 1))
        self.assertEqual(r["role"], "secondary metric of H2b")
        self.assertAlmostEqual(r["fisher"]["p_value"], 1.0, places=6)
        self.assertNotIn("H2b-reinclusion", self.evaluation["holm_family"])

    def test_shared_network_reinclusion_is_descriptive_only(self):
        r = self.by_id["X-reinclusion-shared"]
        a, b = r["groups"]["a"], r["groups"]["b"]
        # one observation per faulted agent: two per shared-network run
        self.assertEqual((a["reincluded"], a["censored"], b["reincluded"], b["censored"]), (40, 0, 10, 30))
        self.assertIsNone(r["fisher"])
        self.assertAlmostEqual(b["median_reincluded_seconds"], 2.0, places=6)

    def test_exploratory_penalty(self):
        x = self.by_id["X-penalty"]
        self.assertEqual(set(x["summary"]), {"verification-driven-fixed"})
        self.assertEqual(x["summary"]["verification-driven-fixed"]["min_margin"], 4)

    def test_deprioritized_threshold_boundary(self):
        """A median difference of exactly 1 round is meaningful, 0 is not."""
        root = Path(tempfile.mkdtemp())
        for i in range(3):
            fault_run(root, i, "dual-trust-adaptive", "full", completion=10, min_o=0.6, deprio=1, back=1, scenario=SHARED)
            fault_run(root, i, "dual-trust-adaptive", ABLATION, completion=10, min_o=0.6, deprio=2, back=1, scenario=SHARED)
        d = {r["id"]: r for r in hypotheses.evaluate(self.config, discover_runs(root))["results"]}["H3b-deprioritized"]
        self.assertEqual((d["median_difference"]["estimate"], d["engineering_meaningful"]), (-1.0, True))

    def test_report_files(self):
        out = Path(tempfile.mkdtemp())
        report.write(self.evaluation, out)
        for name in ("runs.csv", "agents.csv", "incomplete.csv", "results.json", "results.md", "figures/H2b.png", "figures/H3b-minO.png", "figures/H2b-reinclusion.png", "figures/X-reinclusion-shared.png", "figures/properties.png", "figures/X-penalty.png"):
            self.assertTrue((out / name).is_file(), name)
        saved = json.loads((out / "results.json").read_text())
        self.assertEqual(saved["runs_incomplete"], 1)
        text = (out / "results.md").read_text()
        self.assertIn("H2b", text)
        self.assertIn("Sensitivity analyses", text)
        self.assertIn("runs with first-task loss excluded", text)
        self.assertIn("Data quality: first-task loss", text)
        self.assertIn("Fault schedule and manipulation check", text)
        self.assertIn("| H1[verification-only] | 0 | no data |", text)
        self.assertIn("H1-negative-control[performance-only] (negative control, not counted) | 0 | no data", text)
        self.assertIn("lowest O by failure order", text)
        self.assertIn("re-inclusion time (descriptive only)", text)
        self.assertIn("window_timeouts_below_3", (out / "runs.csv").read_text().splitlines()[0])
        self.assertIn("fail_order", (out / "agents.csv").read_text().splitlines()[0])
        self.assertIn("first_task_lost_agents", (out / "runs.csv").read_text().splitlines()[0])
        self.assertIn("FAIL runs entered at budget: a=0 b=1", text)
        self.assertIn("deprioritized_rounds", (out / "agents.csv").read_text().splitlines()[0])
        self.assertIn("Confirmatory decisions (combined rule)", text)
        self.assertIn("**SUPPORTED**", text)
        self.assertIn("Monte Carlo permutation p-value", text)
        rows = (out / "confirmatory.csv").read_text().splitlines()
        self.assertEqual(len(rows), 4)
        self.assertIn("verdict", rows[0])

    def test_confirmatory_decisions_combine_three_components(self):
        decisions = {d["id"]: d for d in self.evaluation["confirmatory_decisions"]}
        self.assertEqual(sorted(decisions), ["H2b", "H3b-deprioritized", "H3b-minO"])
        self.assertEqual({k: d["predicted_direction"] for k, d in decisions.items()},
                         {"H2b": "two_sided", "H3b-minO": "a_gt_b", "H3b-deprioritized": "a_lt_b"})
        for d in decisions.values():
            self.assertEqual((d["holm_p_below_alpha"], d["ci_excludes_zero_in_direction"], d["threshold_met_in_direction"], d["verdict"]),
                             (True, True, True, "SUPPORTED"), d["id"])
        h2b = decisions["H2b"]
        self.assertEqual((h2b["observed_direction"], h2b["observed_direction_label"]), ("a_lt_b", "a_faster"))
        self.assertEqual(decisions["H3b-minO"]["observed_direction_label"], "a_gt_b")  # no labels configured
        # fraction_of_b_median semantics kept: 0.1 x median(b) = 1.4
        self.assertAlmostEqual(h2b["engineering_threshold_value"], 1.4)
        self.assertLess(h2b["effect"], -1.4)
        self.assertEqual({**self.by_id["H2b"]["decision"], "id": "H2b", "metric": "completion_seconds"}, h2b)
        self.assertEqual((self.evaluation["holm_family_size"], self.evaluation["holm_missing"]), (3, []))

    def test_h2b_two_sided_supported_when_b_is_faster(self):
        """Two-sided H2b: a significant, meaningful difference in the other
        direction (fixed faster) is SUPPORTED and reported as b_faster."""
        root = Path(tempfile.mkdtemp())
        for i in range(8):
            fault_run(root, i, "dual-trust-adaptive", "full", completion=14 + i * 0.05, min_o=0.6, deprio=0, back=1)
            fault_run(root, i, "verification-driven-fixed", "full", completion=10 + i * 0.05, min_o=0.9, deprio=0, back=1)
        evaluation = hypotheses.evaluate(self.config, discover_runs(root))
        d = {d["id"]: d for d in evaluation["confirmatory_decisions"]}["H2b"]
        self.assertEqual(d["predicted_direction"], "two_sided")
        self.assertGreater(d["effect"], d["engineering_threshold_value"])
        self.assertGreater(d["ci_low"], 0)
        self.assertEqual((d["holm_p_below_alpha"], d["ci_excludes_zero_in_direction"], d["threshold_met_in_direction"], d["verdict"]),
                         (True, True, True, "SUPPORTED"))
        self.assertEqual((d["observed_direction"], d["observed_direction_label"]), ("a_gt_b", "b_faster"))
        out = Path(tempfile.mkdtemp())
        report.write(evaluation, out)
        text = (out / "results.md").read_text()
        self.assertIn("| H2b | two-sided (either) | b_faster |", text)
        self.assertIn("b_faster", (out / "confirmatory.csv").read_text())

    def test_h2b_two_sided_ci_crossing_zero_is_not_supported(self):
        """Overlapping groups: the bootstrap interval contains 0, so H2b is
        NOT_SUPPORTED whatever the other components say."""
        root = Path(tempfile.mkdtemp())
        a_times = [10, 12, 14, 16, 18, 20, 22, 30]
        b_times = [11, 13, 15, 17, 19, 21, 23, 9]
        for i, (ta, tb) in enumerate(zip(a_times, b_times)):
            fault_run(root, i, "dual-trust-adaptive", "full", completion=ta, min_o=0.6, deprio=0, back=1)
            fault_run(root, i, "verification-driven-fixed", "full", completion=tb, min_o=0.9, deprio=0, back=1)
        evaluation = hypotheses.evaluate(self.config, discover_runs(root))
        d = {d["id"]: d for d in evaluation["confirmatory_decisions"]}["H2b"]
        self.assertLessEqual(d["ci_low"], 0)
        self.assertGreaterEqual(d["ci_high"], 0)
        self.assertFalse(d["ci_excludes_zero_in_direction"])
        self.assertFalse(d["holm_p_below_alpha"])
        self.assertEqual(d["verdict"], "NOT_SUPPORTED")

    def test_two_sided_components(self):
        ci = lambda low, high: stats.BootstrapCI((low + high) / 2, low, high, 10, 1)
        self.assertTrue(hypotheses.ci_excludes_zero(ci(-2.0, -0.1), "two_sided"))
        self.assertTrue(hypotheses.ci_excludes_zero(ci(0.1, 2.0), "two_sided"))
        self.assertFalse(hypotheses.ci_excludes_zero(ci(-1.0, 1.0), "two_sided"))
        self.assertFalse(hypotheses.ci_excludes_zero(ci(0.0, 1.0), "two_sided"))  # strict
        self.assertTrue(hypotheses.threshold_met(-1.4, 1.4, "two_sided"))
        self.assertTrue(hypotheses.threshold_met(1.4, 1.4, "two_sided"))
        self.assertFalse(hypotheses.threshold_met(1.3, 1.4, "two_sided"))
        self.assertEqual([hypotheses.observed_direction(v) for v in (-1, 1, 0, None)], ["a_lt_b", "a_gt_b", "equal", None])

    def test_wrong_direction_is_not_supported(self):
        """Same data, H2b predicted the other way round: significant and
        meaningful in magnitude, but NOT_SUPPORTED."""
        config = copy.deepcopy(self.config)
        next(h for h in config["hypotheses"] if h["id"] == "H2b")["predicted_direction"] = "a_gt_b"
        evaluation = hypotheses.evaluate(config, discover_runs(self.root))
        d = {d["id"]: d for d in evaluation["confirmatory_decisions"]}["H2b"]
        self.assertEqual((d["holm_p_below_alpha"], d["ci_excludes_zero_in_direction"], d["threshold_met_in_direction"], d["verdict"]),
                         (True, False, False, "NOT_SUPPORTED"))
        h2b = {r["id"]: r for r in evaluation["results"]}["H2b"]
        self.assertTrue(h2b["engineering_meaningful"])  # the undirected magnitude check alone would pass

    def test_confirmatory_comparison_requires_a_direction(self):
        config = copy.deepcopy(self.config)
        del next(h for h in config["hypotheses"] if h["id"] == "H3b-minO")["predicted_direction"]
        with self.assertRaises(ValueError):
            hypotheses.evaluate(config, [])
        next(h for h in config["hypotheses"] if h["id"] == "H3b-minO")["predicted_direction"] = "lower"
        with self.assertRaises(ValueError):
            hypotheses.evaluate(config, [])

    def test_below_threshold_and_missing_family_members(self):
        """H2b significant with the CI below 0 but |Δ| < 10% of median(b):
        NOT_SUPPORTED. Without H3b data the family still has 3 members: the
        two missing p-values enter as 1 and are flagged."""
        root = Path(tempfile.mkdtemp())
        for i in range(6):
            fault_run(root, i, "dual-trust-adaptive", "full", completion=10 + i * 0.01, min_o=0.6, deprio=0, back=1)
            fault_run(root, i, "verification-driven-fixed", "full", completion=10.5 + i * 0.01, min_o=0.9, deprio=0, back=1)
        evaluation = hypotheses.evaluate(self.config, discover_runs(root))
        by_id = {r["id"]: r for r in evaluation["results"]}
        self.assertEqual((evaluation["holm_family_size"], evaluation["holm_missing"]), (3, ["H3b-deprioritized", "H3b-minO"]))
        h2b = by_id["H2b"]
        self.assertAlmostEqual(h2b["p_value"], 2 / 924, delta=0.001)  # exact: complete separation, 6 vs 6
        self.assertAlmostEqual(h2b["holm"]["p_holm"], 3 * h2b["p_value"])  # family size 3, not 1
        d = h2b["decision"]
        self.assertEqual((d["holm_p_below_alpha"], d["ci_excludes_zero_in_direction"], d["threshold_met_in_direction"], d["verdict"]),
                         (True, True, False, "NOT_SUPPORTED"))
        for hid in ("H3b-minO", "H3b-deprioritized"):
            m = by_id[hid]
            self.assertEqual((m["holm"]["p_holm"], m["holm"]["reject"], m["holm"]["missing"]), (1.0, False, True))
            self.assertEqual(m["decision"]["verdict"], "NOT_SUPPORTED")
            self.assertTrue(any("Holm family as p = 1" in f for f in m["decision"]["flags"]))
        out = Path(tempfile.mkdtemp())
        report.write(evaluation, out)
        self.assertIn("p-value not computable for H3b-deprioritized, H3b-minO", (out / "results.md").read_text())

    def test_decision_components_are_strict(self):
        boot = stats.BootstrapCI(-1.0, -2.0, 0.0, 10, 1)
        self.assertFalse(hypotheses.ci_excludes_zero(boot, "a_lt_b"))  # upper bound 0 does not exclude 0
        self.assertTrue(hypotheses.ci_excludes_zero(stats.BootstrapCI(-1.0, -2.0, -0.1, 10, 1), "a_lt_b"))
        self.assertTrue(hypotheses.ci_excludes_zero(stats.BootstrapCI(1.0, 0.1, 2.0, 10, 1), "a_gt_b"))
        self.assertFalse(hypotheses.ci_excludes_zero(stats.BootstrapCI(1.0, 0.0, 2.0, 10, 1), "a_gt_b"))
        self.assertIsNone(hypotheses.ci_excludes_zero(stats.BootstrapCI(None, None, None, 10, 1), "a_gt_b"))
        # the threshold itself counts (as engineering_meaningful), with the sign
        self.assertTrue(hypotheses.threshold_met(-1.0, 1.0, "a_lt_b"))
        self.assertFalse(hypotheses.threshold_met(1.0, 1.0, "a_lt_b"))
        self.assertTrue(hypotheses.threshold_met(0.1, 0.1, "a_gt_b"))
        self.assertFalse(hypotheses.threshold_met(0.09, 0.1, "a_gt_b"))
        self.assertIsNone(hypotheses.threshold_met(None, 0.1, "a_gt_b"))
        holm = {"p_holm": 0.05, "missing": False}
        result = {"predicted_direction": "a_lt_b", "ci_excludes_zero_in_direction": True, "threshold_met_in_direction": True,
                  "median_difference": {"estimate": -2.0, "ci_low": -3.0, "ci_high": -1.0}, "engineering_threshold_value": 1.0}
        self.assertEqual(hypotheses.confirmatory_decision(result, holm, 0.05)["verdict"], "NOT_SUPPORTED")  # p = alpha
        self.assertEqual(hypotheses.confirmatory_decision(result, {"p_holm": 0.049, "missing": False}, 0.05)["verdict"], "SUPPORTED")


class EvidenceAndTraceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.config = hypotheses.load_config(CONFIG)

    def _h2a_run(self, root, name, candidates_t, mode="verification-only", outcome="PASS", with_final=True):
        """temporary-timeout scenario, faulted agent t; candidates_t: list of
        dicts for t's candidate records (missing keys allowed)."""
        events = [synth.start(0)]
        for k, record in enumerate(candidates_t):
            a = synth.assignment(1 + k, "n", [("n", 1, 1)])
            a["metrics"]["causal_trace"]["candidates"].append({"agent_id": "t", "state": "healthy", "eligible": True, **record})
            events.append(a)
        if with_final:
            events.append(synth.final(10))
        synth.write_run(root / name, events, mode=mode, scenario="temporary-timeout-recovery", run_id=name, outcome=outcome,
                        ground_truth={"t": "intermittently_unavailable", "n": "honest"}, fault=(["t"], 1.0, 2.0))

    def test_delta_s_zero_uses_an_absolute_tolerance_of_1e9(self):
        root = Path(tempfile.mkdtemp())
        so = lambda s: {"security_trust": s, "operational_reliability": 1.0}
        self._h2a_run(root, "noise", [so(1.0), so(1.0 - 5e-10), so(0.9999999999)])
        self._h2a_run(root, "drop", [so(1.0), so(1.0 - 1e-6)])
        h2a = {r["id"]: r for r in hypotheses.evaluate(self.config, discover_runs(root))["results"]}["H2a[verification-only]"]
        holds = {row["run_id"]: row["holds"] for row in h2a["rows"]}
        self.assertEqual(holds, {"noise": True, "drop": False})
        self.assertEqual(hypotheses.DELTA_S_TOLERANCE, 1e-9)

    def test_missing_s_or_o_is_not_read_as_zero(self):
        root = Path(tempfile.mkdtemp())
        # one record without S (would have looked like ΔS = 1 before)
        self._h2a_run(root, "no-s", [{"security_trust": 1.0, "operational_reliability": 1.0}, {"operational_reliability": 0.9}])
        self._h2a_run(root, "null-s", [{"security_trust": None, "operational_reliability": 1.0}])
        evaluation = hypotheses.evaluate(self.config, discover_runs(root))
        h2a = {r["id"]: r for r in evaluation["results"]}["H2a[verification-only]"]
        self.assertEqual((h2a["trials"], h2a["successes"], h2a["not_applicable"]), (0, 0, 2))
        self.assertTrue(all("S missing in decision-trace records of t" in k for k in h2a["not_evaluable"]))
        metrics = {m.run.run_id: m for m in evaluation["metrics"]}
        t = metrics["no-s"].agents["t"]
        self.assertEqual((t.delta_s, t.min_o, t.s_missing_records, t.o_missing_records), (None, 0.9, 1, 0))
        self.assertEqual(sorted((g["run_id"], g["records_without_s"]) for g in evaluation["trace_gaps"]), [("no-s", 1), ("null-s", 1)])
        out = Path(tempfile.mkdtemp())
        report.write(evaluation, out)
        self.assertIn("Decision-trace records without S or O", (out / "results.md").read_text())

    def test_missing_o_excludes_the_run_from_h3b_min_o_with_a_reason(self):
        root = Path(tempfile.mkdtemp())
        for i, variant in enumerate(("full", ABLATION)):
            fault_run(root, i, "dual-trust-adaptive", variant, completion=10, min_o=0.6, deprio=0, back=1, scenario=SHARED, pair=True)
        # a full run whose u records lack O
        fault_run(root, 7, "dual-trust-adaptive", "full", completion=10, min_o=0.6, deprio=0, back=1, scenario=SHARED, pair=True)
        source = root / f"f-{SHARED}-dual-trust-adaptive-full-7"
        lines = [json.loads(l) for l in (source / "events.jsonl").read_text().splitlines()]
        for e in lines:
            for c in ((e.get("metrics") or {}).get("causal_trace") or {}).get("candidates") or []:
                if c["agent_id"] == "u":
                    del c["operational_reliability"]
        (source / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in lines))
        evaluation = hypotheses.evaluate(self.config, discover_runs(root))
        o = {r["id"]: r for r in evaluation["results"]}["H3b-minO"]
        self.assertEqual((o["n_a"], o["n_b"]), (1, 1))
        reasons = o["excluded_reasons"]["a"]
        self.assertEqual(len(reasons), 1)
        self.assertIn("O missing in decision-trace records of u", reasons[0]["reason"])

    def test_pass_without_verified_final_is_an_evidence_error(self):
        root = Path(tempfile.mkdtemp())
        so = {"security_trust": 1.0, "operational_reliability": 1.0}
        self._h2a_run(root, "ok", [so])
        self._h2a_run(root, "no-final", [so], with_final=False)
        self._h2a_run(root, "fail-no-final", [so], outcome="FAIL", with_final=False)
        evaluation = hypotheses.evaluate(self.config, discover_runs(root))
        self.assertEqual((evaluation["runs_valid"], evaluation["runs_incomplete"], evaluation["evidence_errors"]), (2, 1, 1))
        self.assertEqual(evaluation["incomplete"][0]["run_id"], "no-final")
        self.assertIn("evidence_error: PASS run without a verified final event", evaluation["incomplete"][0]["reason"])
        out = Path(tempfile.mkdtemp())
        report.write(evaluation, out)
        text = (out / "results.md").read_text()
        self.assertIn("1 evidence errors (1 PASS without a verified final event, 0 budget_mismatch", text)
        self.assertIn("no-final", (out / "incomplete.csv").read_text())


if __name__ == "__main__":
    unittest.main()
