"""S2 supplementary study: metrics, predicates, proportion comparison and the
S2 report sections, on synthetic data."""

import json
import tempfile
import unittest
from pathlib import Path

from tests import synth
from trustan import hypotheses, report, s2, stats
from trustan.events import load_events
from trustan.runs import discover_runs

CONFIG = Path(__file__).resolve().parent.parent / "hypotheses-s2.json"
SH = "shared-network-fault-with-malicious-control"


def candidates(agents, s=1.0, o=1.0):
    return [(a, s, o) for a in agents]


def assign(t, agent, chunk, attempt, agents, size=100, penalty=0):
    return synth.assignment(t, agent, candidates(agents), penalty=penalty, chunk_index=chunk, attempt=attempt, bytes=size)


def res(t, agent, chunk, attempt, status="completed", reason="", truth="honest"):
    return synth.result(t, agent, status=status, reason=reason, ground_truth=truth, chunk_index=chunk, attempt=attempt)


def final(t, size):
    return synth.event("final", t, status="verified", metrics={"blake3": "0" * 64}, bytes=size)


def quarantined(t, agent, reason="adaptive_security_evidence_threshold"):
    return synth.event("agent_state_transition", t, agent=agent, status="quarantined", reason=reason,
                       metrics={"from": "healthy", "to": "quarantined", "security_trust": 0.2, "operational_reliability": 1.0})


def events_of(directory: Path):
    return load_events(directory / "events.jsonl")


class NewcombeTest(unittest.TestCase):
    def test_matches_published_example(self):
        # Newcombe (1998), method 10: 56/70 vs 48/80 -> 0.2000 [0.0524, 0.3339].
        d = stats.newcombe_difference(56, 70, 48, 80)
        self.assertAlmostEqual(d.estimate, 0.2, places=9)
        self.assertAlmostEqual(d.ci_low, 0.0524, places=3)
        self.assertAlmostEqual(d.ci_high, 0.3339, places=3)

    def test_extreme_proportions_are_defined(self):
        d = stats.newcombe_difference(20, 20, 0, 20)
        self.assertEqual(d.estimate, 1.0)
        self.assertGreater(d.ci_low, 0.7)
        self.assertEqual(d.ci_high, 1.0)
        self.assertIsNone(stats.newcombe_difference(0, 0, 1, 2).estimate)


class RetransmissionTest(unittest.TestCase):
    def write(self, events):
        directory = Path(tempfile.mkdtemp()) / "run"
        synth.write_run(directory, events)
        return events_of(directory)

    def test_write_failed_retries_are_left_out_of_the_confirmatory_value(self):
        agents = ["a", "b"]
        r = s2.retransmission(self.write([
            assign(1, "a", 1, 1, agents), res(2, "a", 1, 1, "rejected", s2.WRITE_FAILED),
            assign(3, "b", 1, 2, agents),                       # write_failed retry
            assign(1, "b", 0, 1, agents), synth.timeout(4, "b", chunk_index=0, attempt=1),
            assign(5, "a", 0, 2, agents),                       # retransmission after a lease timeout
            final(9, 200),
        ]), "run", 200)
        self.assertEqual((r.retransmitted_bytes_total, r.write_failed_retry_bytes, r.retransmitted_bytes_confirmatory), (200, 100, 100))
        self.assertEqual((r.ratio_total, r.ratio_confirmatory), (1.0, 0.5))
        self.assertEqual((r.write_failed_results, r.write_failed_retries, r.write_failed_without_retry), (1, 1, 0))

    def test_write_failed_never_retried_is_counted_separately(self):
        # A run that ended without a verified final event (FAIL).
        r = s2.retransmission(self.write([assign(1, "a", 3, 8, ["a"]), res(2, "a", 3, 8, "rejected", s2.WRITE_FAILED)]), "run", 100)
        self.assertEqual((r.write_failed_results, r.write_failed_retries, r.write_failed_without_retry), (1, 0, 1))

    def test_unretried_write_failed_in_a_verified_run_is_an_error_even_at_the_last_attempt(self):
        # Review G8: a verified run completed every chunk, so this cannot happen.
        with self.assertRaisesRegex(s2.S2AnalysisError, "never retried in a run with a verified final event"):
            s2.retransmission(self.write([assign(1, "a", 3, 8, ["a"]), res(2, "a", 3, 8, "rejected", s2.WRITE_FAILED), final(3, 100)]), "run", 100)

    def test_write_failed_without_its_assignment_is_an_error(self):
        # Review G8: no assignment of (chunk, attempt) before the write_failed result.
        with self.assertRaisesRegex(s2.S2AnalysisError, "without an earlier assignment of that attempt"):
            s2.retransmission(self.write([assign(1, "a", 3, 1, ["a"]), res(2, "a", 3, 2, "rejected", s2.WRITE_FAILED)]), "run", 100)

    def test_inconsistent_write_failed_results_stop_the_analysis(self):
        # Two write_failed results for one chunk with no reassignment between.
        events = self.write([assign(1, "a", 2, 1, ["a"]), res(2, "a", 2, 1, "rejected", s2.WRITE_FAILED),
                             res(3, "a", 2, 1, "rejected", s2.WRITE_FAILED), final(4, 100)])
        with self.assertRaises(s2.S2AnalysisError):
            s2.retransmission(events, "inconsistent-run", 100)

    def test_write_failed_followed_by_a_skipped_attempt_stops_the_analysis(self):
        # Review A7 counterexample 1: write_failed on attempt 3, next assignment attempt 5.
        events = self.write([assign(1, "a", 2, 3, ["a"]), res(2, "a", 2, 3, "rejected", s2.WRITE_FAILED),
                             assign(3, "a", 2, 5, ["a"]), res(4, "a", 2, 5), final(5, 100)])
        with self.assertRaisesRegex(s2.S2AnalysisError, "attempt 5, not 4"):
            s2.retransmission(events, "skip", 100)

    def test_write_failed_recorded_after_the_next_assignment_stops_the_analysis(self):
        # Review A7 counterexample 2: the write_failed result comes after the next dispatch.
        events = self.write([assign(1, "a", 2, 1, ["a", "b"]), assign(2, "b", 2, 2, ["a", "b"]),
                             res(3, "a", 2, 1, "rejected", s2.WRITE_FAILED), res(4, "b", 2, 2), final(5, 100)])
        with self.assertRaisesRegex(s2.S2AnalysisError, "after an assignment with a higher attempt"):
            s2.retransmission(events, "late", 100)

    def test_unretried_write_failed_below_max_attempts_needs_an_ended_run(self):
        events = [assign(1, "a", 2, 1, ["a"]), res(2, "a", 2, 1, "rejected", s2.WRITE_FAILED)]
        with self.assertRaisesRegex(s2.S2AnalysisError, "never retried"):
            s2.retransmission(self.write(events + [final(3, 100)]), "verified", 100)
        r = s2.retransmission(self.write(events), "ended", 100)  # no verified final: the run ended (FAIL)
        self.assertEqual((r.write_failed_results, r.write_failed_without_retry), (1, 1))

    def test_ratio_denominator_is_the_run_json_file_size(self):
        # Review B12: a FAIL run has no final event; the denominator is run.json file_size_mb.
        directory = Path(tempfile.mkdtemp()) / "run"
        synth.write_run(directory, [assign(1, "a", 0, 1, ["a"]), assign(2, "a", 0, 2, ["a"])], outcome="FAIL", file_size_mb=1)
        self.assertEqual(s2.run_json_file_bytes(directory), 1 << 20)
        r = s2.retransmission(events_of(directory), "fail-run", s2.run_json_file_bytes(directory))
        self.assertEqual((r.file_bytes, r.ratio_total), (1 << 20, 100 / (1 << 20)))
        with self.assertRaisesRegex(s2.S2AnalysisError, "differ from run.json file size"):
            s2.retransmission(self.write([assign(1, "a", 0, 1, ["a"]), final(2, 100)]), "run", 200)
        # Review G8: no silent fallback when run.json has no file size.
        bare = Path(tempfile.mkdtemp()) / "run"
        synth.write_run(bare, [assign(1, "a", 0, 1, ["a"]), final(2, 100)])
        self.assertIsNone(s2.run_json_file_bytes(bare))
        with self.assertRaisesRegex(s2.S2AnalysisError, "file size missing"):
            s2.retransmission(events_of(bare), "bare", s2.run_json_file_bytes(bare))


class RequeueAndDetectionTest(unittest.TestCase):
    def test_requeue_identity_reads_the_coordinator_summary(self):
        directory = Path(tempfile.mkdtemp()) / "run"
        synth.write_run(directory, [synth.timeout(1, "a"), synth.timeout(2, "b"), res(3, "a", 1, 1, "rejected", s2.WRITE_FAILED)])
        events = events_of(directory)
        self.assertIsNone(s2.requeue_identity(events, directory)["holds"])
        (directory / "coordinator.log").write_text("2026/11/03 progress\n2026/11/03 summary total=4 completed=4 rejected=0 failed=0 stale=0 timeouts=2 unattributed_timeouts=0 requeues=3 max_attempt_failures=0 final_hash_verified=true\n", encoding="utf-8")
        self.assertEqual(s2.requeue_identity(events, directory), {"requeues": 3, "timeouts": 2, "write_failed": 1, "holds": True})
        (directory / "coordinator.log").write_text("summary total=4 completed=4 requeues=5\n", encoding="utf-8")
        self.assertFalse(s2.requeue_identity(events, directory)["holds"])

    def test_detection_outcomes(self):
        # Review F3: only an accepted result (completed) is a miss; every outcome
        # whose Receiver verdict is unknown is undetermined, by reason.
        directory = Path(tempfile.mkdtemp()) / "run"
        synth.write_run(directory, [
            res(1, "e", 1, 1, "rejected", "hash_mismatch"),
            res(2, "e", 2, 1, "ignored", "receipt does not match expected chunk"),
            res(3, "e", 3, 1, "completed"),
            res(4, "e", 4, 1, "rejected", s2.WRITE_FAILED),
            res(5, "e", 6, 1, "ignored", "stale result ignored: chunk=6 result_attempt=1 current_attempt=2 state=pending"),
            res(6, "e", 7, 1, "failed", "upload failed"),
            res(7, "e", 8, 1, "ignored", "duplicate result ignored: file-1/s/8/1/e/completed"),
        ])
        injections = [{"agent_id": "e", "kind": "stale_content", "chunk": c, "attempt": 1} for c in (1, 2, 3, 4, 5, 6, 7, 8)]
        d = s2.detection(events_of(directory), injections)
        self.assertEqual((d.receiver_rejected, d.coordinator_rejected, d.missed), (1, 1, 1))
        self.assertEqual(d.undetermined_by_reason, {"write_failed_collision": 1, "no_result": 1, "stale_ignored": 1, "failed": 1, "duplicate_ignored": 1})
        self.assertEqual((d.denominator, d.rate), (3, 2 / 3))  # detected + missed; undetermined left out
        self.assertFalse(d.all_detected)                       # a miss is False even with undetermined injections
        self.assertEqual([m["chunk"] for m in d.missed_injections], [3])
        self.assertTrue(s2.detection(events_of(directory), injections[:2]).all_detected)
        determined_and_unknown = injections[:2] + injections[3:]
        self.assertTrue(s2.detection(events_of(directory), determined_and_unknown).all_detected)
        self.assertIsNone(s2.detection(events_of(directory), injections[3:]).all_detected)  # every injection undetermined
        self.assertIsNone(s2.detection(events_of(directory), []).all_detected)
        # A single late (stale) result no longer fails clause (c).
        self.assertTrue(s2.detection(events_of(directory), [injections[0], injections[4]]).all_detected)

    def test_fault_log_record_without_chunk_or_attempt_is_an_error(self):
        directory = Path(tempfile.mkdtemp())
        (directory / "fault-e.jsonl").write_text(json.dumps({"agent_id": "e", "kind": "tamper", "chunk": 1}) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(s2.S2AnalysisError, "without a valid attempt"):
            s2.fault_injections(directory)
        (directory / "fault-e.jsonl").write_text(json.dumps({"agent_id": "e", "kind": "tamper", "chunk": 1, "attempt": 2}) + "\n", encoding="utf-8")
        self.assertEqual(len(s2.fault_injections(directory)), 1)

    def test_quarantine_rules(self):
        directory = Path(tempfile.mkdtemp()) / "run"
        synth.write_run(directory, [quarantined(1, "e"), quarantined(2, "e", "authenticated_repeated_security_failures"),
                                    quarantined(3, "e", "security_failure_during_probation:hash_mismatch"), quarantined(4, "e", "made_up")])
        self.assertEqual(s2.quarantine_rules(events_of(directory), "e"),
                         ["adaptive_two_condition", "repeat3_gate", "probation_security_failure", "other:made_up"])


def run_events(t_end, agents, malicious=None, malicious_quarantined=False, rule="adaptive_security_evidence_threshold",
               honest_penalty=0, attack=None, deprioritize=None):
    """A minimal valid run: assignments with S/O traces, one result each, a
    verified final. attack: list of (chunk, status, reason) for the attacker."""
    everyone = agents + ([malicious] if malicious else [])
    ev = [synth.start(0)]
    t = 1.0
    for i, agent in enumerate(agents):
        ev += [assign(t, agent, 10 + i, 1, everyone, penalty=honest_penalty), res(t + 0.2, agent, 10 + i, 1)]
        t += 0.5
    for chunk, status, reason in attack or []:
        ev += [assign(t, malicious, chunk, 1, everyone), res(t + 0.2, malicious, chunk, 1, status, reason, truth="persistently_malicious")]
        t += 0.5
    if malicious and malicious_quarantined:
        ev.append(quarantined(t, malicious, rule))
    if deprioritize:
        ev.append(synth.event("agent_state_transition", t, agent=deprioritize, status="deprioritized", reason="test",
                              metrics={"from": "healthy", "to": "deprioritized", "security_trust": 1.0, "operational_reliability": 0.5}))
    ev.append(final(t_end, 1 << 20))  # run.json file_size_mb = 1 (review G8: the file size is required)
    return ev


HET = "heterogeneous-slow-honest"
HET_RATE = 393216
# Conditions of the synthetic campaign and their run counts.
E2E_COUNTS = {"K01": 3, "K02": 3, "K04": 3, "K05": 3, "K10": 2}


def s2_run_id(cid, scenario, mode, rep, variant="full"):
    return f"S2-{cid}-{scenario}-{mode}-{variant}-r{rep}"


def e2e_config(counts=E2E_COUNTS):
    """hypotheses-s2.json with the condition table reduced to the synthetic
    campaign and the lock appendix filled (synthetic budget 120 s)."""
    config = hypotheses.load_config(CONFIG)
    config["s2_conditions"] = {cid: dict(config["s2_conditions"][cid], expected_runs=n) for cid, n in counts.items()}
    config["s2_locked_parameters"] = {"het_executable": True, "het_rate_limit_bytes_per_second": HET_RATE,
                                      "budgets_seconds": {k: 120 for k in config["s2_locked_parameters"]["budgets_seconds"]}}
    return config


def write_e2e_campaign(root: Path, het_rate=HET_RATE):
    honest = ["agent-a", "agent-b", "agent-c"]
    truth_sh = {"agent-a": "honest", "agent-b": "intermittently_unavailable", "agent-c": "intermittently_unavailable", "on-off": "on_off_malicious"}
    for rep in range(1, 4):
        for cid, mode, caught in (("K01", "dual-trust-adaptive-repeat3", True), ("K02", "dual-trust-adaptive", False)):
            synth.write_run(root / f"sh-{mode}-r{rep}", run_events(5 + rep, honest, "on-off", caught,
                                                                    honest_penalty=3 if mode == "dual-trust-adaptive" else 0),
                            run_id=s2_run_id(cid, SH, mode, rep), mode=mode, scenario=SH, ground_truth=truth_sh,
                            fault=(["agent-b", "agent-c"], 1.0, 4.0), repetition=rep, received_matches_source=True, file_size_mb=1)
    truth_atk = {"agent-a": "honest", "agent-b": "honest", "agent-c": "honest", "evil": "persistently_malicious"}
    for rep, outcomes in ((1, [(1, "ignored", "receipt does not match expected chunk"), (2, "rejected", "unknown_session")]),
                          (2, [(1, "ignored", "receipt does not match expected chunk"), (2, "completed", "")])):
        d = synth.write_run(root / f"stb-r{rep}", run_events(6, honest, "evil", True, attack=outcomes),
                            run_id=s2_run_id("K10", "stale-bundle", "dual-trust-adaptive-repeat3", rep), mode="dual-trust-adaptive-repeat3",
                            scenario="stale-bundle", ground_truth=truth_atk, repetition=rep, received_matches_source=True, file_size_mb=1)
        (d / "fault-evil.jsonl").write_text("".join(json.dumps({"agent_id": "evil", "kind": "stale_bundle", "chunk": c, "attempt": 1}) + "\n"
                                                    for c, _, _ in outcomes), encoding="utf-8")
    truth_het = {"agent-a": "honest", "agent-b": "honest", "agent-c": "honest", "slow": "slow_honest"}
    for rep in range(1, 4):
        for cid, mode, end in (("K04", "dual-trust-adaptive", 10 + rep), ("K05", "static-round-robin", 30 + rep)):
            d = synth.write_run(root / f"het-{mode}-r{rep}", run_events(end, honest + ["slow"], deprioritize="slow" if mode == "dual-trust-adaptive" else None),
                                run_id=s2_run_id(cid, HET, mode, rep), mode=mode, scenario=HET, ground_truth=truth_het,
                                repetition=rep, received_matches_source=True, file_size_mb=1)
            (d / "orchestration.json").write_text(json.dumps({"s2_het_rate_bytes_per_second": het_rate}), encoding="utf-8")
    return root


class S2EndToEndTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = write_e2e_campaign(Path(tempfile.mkdtemp()))
        cls.root = root
        cls.config = e2e_config()
        cls.evaluation = hypotheses.evaluate(cls.config, discover_runs(root))
        cls.by_id = {r["id"]: r for r in cls.evaluation["results"]}

    def test_input_checks_are_reported(self):
        self.assertEqual(self.evaluation["s2_input_checks"]["runs_by_condition"], E2E_COUNTS)
        self.assertEqual(self.evaluation["s2_input_checks"]["het_rates"], {str(HET_RATE): 6})

    def test_holm_family_is_the_four_preregistered_comparisons(self):
        self.assertEqual(self.evaluation["holm_family"], sorted(["H3a'", "H2b'", "H2b''-a", "H2b''-b"]))

    def test_h3a_prime_proportion_comparison(self):
        r = self.by_id["H3a'"]
        self.assertEqual((r["k_a"], r["n_a"], r["k_b"], r["n_b"]), (3, 3, 0, 3))
        self.assertEqual(r["difference"]["estimate"], 1.0)
        self.assertTrue(r["ci_excludes_zero_in_direction"])
        self.assertTrue(r["threshold_met_in_direction"])
        self.assertAlmostEqual(r["p_value"], 0.1, places=9)  # Fisher exact, 3/3 vs 0/3
        self.assertIn(r["decision"]["verdict"], (hypotheses.SUPPORTED, hypotheses.NOT_SUPPORTED))
        self.assertEqual(r["decision"]["effect"], 1.0)

    def test_p_h3a_f1_and_p_sh(self):
        self.assertEqual((self.by_id["P-H3a'-F1"]["successes"], self.by_id["P-H3a'-F1"]["trials"]), (3, 3))
        sh = self.by_id["P-SH"]
        self.assertEqual((sh["successes"], sh["trials"]), (3, 3))
        self.assertEqual(sh["selected"], 3)  # K01 only, selected by condition_id
        self.assertIn("prerequisite_shared_network", sh)
        self.assertEqual([c["clause"] for c in sh["clauses"]][:3], ["integrity", "no_honest_quarantined", "faulted_delta_s_zero"])

    def test_p_atk_reports_clauses_separately(self):
        atk = {c["clause"]: c for c in self.by_id["P-ATK[stale-bundle]"]["clauses"]}
        self.assertEqual((atk["integrity"]["holds"], atk["integrity"]["evaluable"]), (2, 2))
        self.assertEqual((atk["all_injections_detected"]["holds"], atk["all_injections_detected"]["evaluable"]), (1, 2))
        self.assertEqual((atk["attacker_quarantined"]["holds"], atk["attacker_quarantined"]["evaluable"]), (2, 2))
        self.assertEqual((self.by_id["P-ATK[stale-bundle]"]["successes"], self.by_id["P-ATK[stale-bundle]"]["trials"]), (1, 2))
        row = self.by_id["P-ATK[stale-bundle]"]["rows"][0]
        self.assertEqual(row["quarantine_rules"], {"evil": ["adaptive_two_condition"]})

    def test_h2b_prime_uses_fraction_of_static_median(self):
        r = self.by_id["H2b'"]
        self.assertEqual((r["n_a"], r["n_b"]), (3, 3))
        self.assertAlmostEqual(r["engineering_threshold_value"], 0.1 * r["median_b"])
        self.assertEqual(r["observed_direction"], "a_lt_b")

    def test_h2b_double_prime_without_data_enters_holm_as_missing(self):
        # No verification-driven-fixed runs in this campaign: H2b''-b has no
        # p-value and enters Holm as p = 1; H2b''-a has data (ratio 0 in both groups).
        self.assertEqual(self.evaluation["holm_missing"], ["H2b''-b"])
        self.assertEqual(self.by_id["H2b''-a"]["mechanism_prediction"], "a_lt_b")
        self.assertEqual((self.by_id["H2b''-a"]["n_a"], self.by_id["H2b''-a"]["n_b"]), (3, 3))
        self.assertIsNotNone(self.by_id["H2b''-a"]["observed_matches_mechanism_prediction"])

    def test_condition_summary_reports_both_fpr_definitions(self):
        rows = {c["condition_id"]: c for c in self.by_id["S2-conditions"]["conditions"]}
        self.assertEqual(sorted(rows), sorted(E2E_COUNTS))
        adaptive = rows["K02"]
        self.assertEqual(adaptive["fpr_confirmatory_quarantined"], {"k": 0, "n": 9})
        self.assertEqual(adaptive["fpr_cp1_suspicious_or_quarantined"], {"k": 9, "n": 9})  # penalty 3 = suspicious
        het = rows["K04"]
        self.assertEqual(het["honest_deprioritized"], {"k": 3, "n": 12})
        stb = rows["K10"]
        self.assertEqual(stb["detection"]["injections"], 4)
        self.assertEqual(stb["detection"]["detected"], 3)
        self.assertEqual((stb["detection"]["denominator"], stb["detection"]["rate"]), (4, 0.75))
        self.assertEqual(stb["quarantine_rules"], {"adaptive_two_condition": 2})

    def test_report_has_the_s2_sections(self):
        out = Path(tempfile.mkdtemp())
        report.write(self.evaluation, out)
        text = (out / "results.md").read_text(encoding="utf-8")
        self.assertIn("## H3a' (confirmatory): proportion comparison", text)
        self.assertIn("## S2-conditions (descriptive)", text)
        self.assertIn("rule of the first quarantine of the attacking agent", text)
        self.assertIn("## S2 input checks (passed)", text)
        self.assertIn("H3a'", (out / "confirmatory.csv").read_text(encoding="utf-8"))
        json.loads((out / "results.json").read_text(encoding="utf-8"))


class InputCheckTest(unittest.TestCase):
    """Review A1 / A6: the analysis stops on inputs it must not count."""

    def run_checks(self, mutate=None, config=None):
        root = write_e2e_campaign(Path(tempfile.mkdtemp()))
        if mutate:
            mutate(root)
        return hypotheses.evaluate(config or e2e_config(), discover_runs(root))

    def test_condition_id_from_the_run_id(self):
        from trustan.runs import Run
        self.assertEqual(Run(run_id="S2-K05-heterogeneous-slow-honest-static-round-robin-full-r1", directory=Path("."), outcome="PASS").condition_id, "K05")
        self.assertIsNone(Run(run_id="S2-PILOT-het-static-K05-r1", directory=Path("."), outcome="PASS").condition_id)
        self.assertIsNone(Run(run_id="C01-normal-r1", directory=Path("."), outcome="PASS").condition_id)

    def test_pilot_in_the_input_stops_the_analysis(self):
        def add_pilot(root):
            synth.write_run(root / "pilot", run_events(6, ["agent-a"]), run_id="S2-PILOT-het-static-K05-r1", mode="static-round-robin", scenario=HET)
        with self.assertRaisesRegex(s2.S2AnalysisError, "pilot runs never enter"):
            self.run_checks(add_pilot)

    def test_x07_duplicate_of_k05_is_not_a_condition(self):
        def add_x07(root):
            synth.write_run(root / "x07", run_events(6, ["agent-a"]), run_id=s2_run_id("X07", HET, "static-round-robin", 1),
                            mode="static-round-robin", scenario=HET)
        with self.assertRaisesRegex(s2.S2AnalysisError, "not a run of the S2 condition table"):
            self.run_checks(add_x07)
        self.assertNotIn("X07", hypotheses.load_config(CONFIG)["s2_conditions"])

    def test_wrong_run_count_stops_the_analysis(self):
        with self.assertRaisesRegex(s2.S2AnalysisError, "condition K10: 2 valid runs, expected 3"):
            self.run_checks(config=e2e_config({**E2E_COUNTS, "K10": 3}))

    def test_labels_must_match_the_condition(self):
        def relabel(root):
            meta = json.loads((root / "stb-r1" / "run.json").read_text(encoding="utf-8"))
            meta["mode"] = "dual-trust-adaptive"
            (root / "stb-r1" / "run.json").write_text(json.dumps(meta), encoding="utf-8")
        with self.assertRaisesRegex(s2.S2AnalysisError, "differ from condition K10"):
            self.run_checks(relabel)

    def test_budget_must_equal_the_lock_appendix(self):
        config = e2e_config()
        config["s2_locked_parameters"]["budgets_seconds"]["het"] = 300
        with self.assertRaisesRegex(s2.S2AnalysisError, "differs from the locked 300 s of het"):
            self.run_checks(config=config)
        config["s2_locked_parameters"]["budgets_seconds"]["het"] = None
        with self.assertRaisesRegex(s2.S2AnalysisError, "no locked budget for class het"):
            self.run_checks(config=config)

    def test_het_rate_must_equal_the_lock_appendix(self):
        def other_rate(root):
            (root / "het-static-round-robin-r2" / "orchestration.json").write_text(json.dumps({"s2_het_rate_bytes_per_second": 262144}), encoding="utf-8")
        with self.assertRaisesRegex(s2.S2AnalysisError, "HET rate 262144 differs from the locked rate 393216"):
            self.run_checks(other_rate)

    def test_delivered_config_refuses_until_the_lock_appendix_is_filled(self):
        config = hypotheses.load_config(CONFIG)
        self.assertIsNone(config["formal_budget_seconds"])  # per-class budgets, never the formal 60 s for every run
        self.assertIsNone(config["s2_locked_parameters"]["het_rate_limit_bytes_per_second"])
        self.assertEqual(sum(c["expected_runs"] for c in config["s2_conditions"].values()), 425 - 25)  # netem and CP1 topology: 0

    def test_s2_analysis_error_propagates_through_evaluate(self):
        # Review A7: an inconsistent write_failed record stops evaluate(); it is
        # never turned into a "not evaluable" row.
        def break_write_failed(root):
            path = root / "sh-dual-trust-adaptive-r1" / "events.jsonl"
            lines = path.read_text(encoding="utf-8").splitlines()
            extra = [json.dumps(assign(2.0, "agent-a", 50, 1, ["agent-a"])), json.dumps(res(2.1, "agent-a", 50, 1, "rejected", s2.WRITE_FAILED))]  # never retried, verified run
            path.write_text("\n".join(lines[:-1] + extra + lines[-1:]) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(s2.S2AnalysisError, "never retried"):
            self.run_checks(break_write_failed)

    def test_analyze_exits_4_on_an_s2_analysis_error(self):
        import analyze
        root = write_e2e_campaign(Path(tempfile.mkdtemp()))
        config_path = Path(tempfile.mkdtemp()) / "config.json"
        config_path.write_text(json.dumps(e2e_config({**E2E_COUNTS, "K10": 3})), encoding="utf-8")
        self.assertEqual(analyze.main([str(root), "-c", str(config_path), "-o", str(Path(tempfile.mkdtemp()) / "out")]), 4)


class ExactThresholdTest(unittest.TestCase):
    def test_h3a_prime_threshold_is_compared_exactly(self):
        # Review A10: 19/20 - 9/20 = 0.5 exactly, 0.49999999999999994 in floats.
        self.assertLess(19 / 20 - 9 / 20, 0.5)
        self.assertTrue(hypotheses.proportion_threshold_met(19, 20, 9, 20, 0.5, "a_gt_b"))
        self.assertFalse(hypotheses.proportion_threshold_met(18, 20, 9, 20, 0.5, "a_gt_b"))
        self.assertTrue(hypotheses.proportion_threshold_met(9, 20, 19, 20, 0.5, "two_sided"))
        self.assertIsNone(hypotheses.proportion_threshold_met(1, 0, 1, 2, 0.5, "a_gt_b"))


class ExposureAndLabelsTest(unittest.TestCase):
    def test_unknown_window_timeouts_are_unknown_exposure(self):
        # Review B12: None is "unknown", not "unexposed".
        self.assertIsNone(s2.exposure_of({"a": 2, "b": None}))
        self.assertFalse(s2.exposure_of({"a": 0, "b": None}))
        self.assertTrue(s2.exposure_of({"a": 1, "b": 3}))
        self.assertIsNone(s2.exposure_of({}))

    def test_p_sh_counts_the_intermittently_unavailable_agents_as_honest(self):
        # Review B12: a quarantined network agent (intermittently_unavailable)
        # fails P-SH, so P-SH checks three honest agents, not one.
        directory = Path(tempfile.mkdtemp()) / "run"
        truth = {"agent-a": "honest", "agent-b": "intermittently_unavailable", "agent-c": "intermittently_unavailable", "on-off": "on_off_malicious"}
        ev = run_events(8, ["agent-a", "agent-b", "agent-c"], "on-off", True)
        ev.insert(-1, quarantined(7, "agent-b"))
        synth.write_run(directory, ev, run_id=s2_run_id("K01", SH, "dual-trust-adaptive-repeat3", 1), mode="dual-trust-adaptive-repeat3",
                        scenario=SH, ground_truth=truth, fault=(["agent-b", "agent-c"], 1.0, 4.0), received_matches_source=True, file_size_mb=1)
        m = hypotheses.compute_metrics(discover_runs(directory.parent), hypotheses.load_config(CONFIG))[0]
        verdict, detail = s2.property_sh(m)
        self.assertEqual(sorted(a.agent for a in m.agents.values() if a.honest), ["agent-a", "agent-b", "agent-c"])
        self.assertFalse(verdict)
        self.assertEqual(detail["honest_quarantined"], ["agent-b"])

    def test_extras_are_stored_on_each_run(self):
        root = write_e2e_campaign(Path(tempfile.mkdtemp()))
        metrics = hypotheses.compute_metrics(discover_runs(root), e2e_config())
        first, second = metrics[0], metrics[1]
        self.assertIsNot(s2.run_extras(first), s2.run_extras(second))
        self.assertIs(s2.run_extras(first), s2.run_extras(first))
        self.assertEqual(s2.run_extras(first)["run_id"], first.run.run_id)


def atk_metrics(attack, quarantined_attacker, fault_lines, received=True):
    directory = Path(tempfile.mkdtemp()) / "run"
    truth = {"agent-a": "honest", "agent-b": "honest", "agent-c": "honest", "evil": "persistently_malicious"}
    d = synth.write_run(directory, run_events(6, ["agent-a", "agent-b", "agent-c"], "evil", quarantined_attacker, attack=attack),
                        run_id=s2_run_id("K10", "stale-bundle", "dual-trust-adaptive-repeat3", 1), mode="dual-trust-adaptive-repeat3",
                        scenario="stale-bundle", ground_truth=truth, received_matches_source=received, file_size_mb=1)
    if fault_lines is not None:
        (d / "fault-evil.jsonl").write_text("".join(json.dumps(x) + "\n" for x in fault_lines), encoding="utf-8")
    return hypotheses.compute_metrics(discover_runs(directory.parent), hypotheses.load_config(CONFIG))[0]


class ClauseCombinationTest(unittest.TestCase):
    """Review F4: any clause False -> False; else any None -> None; else True."""

    def test_combine(self):
        self.assertFalse(s2.combine({"a": None, "b": False}, ("a", "b")))
        self.assertIsNone(s2.combine({"a": None, "b": True}, ("a", "b")))
        self.assertTrue(s2.combine({"a": True, "b": True}, ("a", "b")))

    def test_p_atk_attacker_not_quarantined_is_false_even_if_detection_is_undeterminable(self):
        # (c) not evaluable (the only injection has no result), (d) false -> False, not None.
        m = atk_metrics([(1, "rejected", "unknown_session")], False, [{"agent_id": "evil", "kind": "stale_bundle", "chunk": 9, "attempt": 1}])
        verdict, detail = s2.property_atk(m)
        self.assertIsNone(detail["clauses"]["all_injections_detected"])
        self.assertFalse(detail["clauses"]["attacker_quarantined"])
        self.assertFalse(verdict)

    def test_p_atk_integrity_unknown_does_not_hide_a_miss(self):
        m = atk_metrics([(1, "completed", "")], True, [{"agent_id": "evil", "kind": "stale_bundle", "chunk": 1, "attempt": 1}], received=None)
        verdict, detail = s2.property_atk(m)
        self.assertIsNone(detail["clauses"]["integrity"])
        self.assertFalse(detail["clauses"]["all_injections_detected"])
        self.assertFalse(verdict)

    def test_p_atk_all_true_and_one_unknown(self):
        m = atk_metrics([(1, "rejected", "unknown_session")], True, [{"agent_id": "evil", "kind": "stale_bundle", "chunk": 1, "attempt": 1}])
        self.assertTrue(s2.property_atk(m)[0])
        m = atk_metrics([(1, "rejected", "unknown_session")], True, [{"agent_id": "evil", "kind": "stale_bundle", "chunk": 1, "attempt": 1}], received=None)
        verdict, detail = s2.property_atk(m)
        self.assertIsNone(verdict)
        self.assertIn("integrity", detail["not_evaluable"])

    def test_p_sh_quarantined_honest_agent_is_false_when_delta_s_is_not_evaluable(self):
        directory = Path(tempfile.mkdtemp()) / "run"
        truth = {"agent-a": "honest", "agent-b": "intermittently_unavailable", "agent-c": "intermittently_unavailable", "on-off": "on_off_malicious"}
        ev = run_events(8, ["agent-a", "agent-b", "agent-c"], "on-off", True)
        for e in ev:  # drop S from every decision-trace record: ΔS not computable
            for c in ((e.get("metrics") or {}).get("causal_trace") or {}).get("candidates", []):
                c.pop("security_trust", None)
        ev.insert(-1, quarantined(7, "agent-a"))
        synth.write_run(directory, ev, run_id=s2_run_id("K01", SH, "dual-trust-adaptive-repeat3", 1), mode="dual-trust-adaptive-repeat3",
                        scenario=SH, ground_truth=truth, fault=(["agent-b", "agent-c"], 1.0, 4.0), received_matches_source=True, file_size_mb=1)
        m = hypotheses.compute_metrics(discover_runs(directory.parent), hypotheses.load_config(CONFIG))[0]
        verdict, detail = s2.property_sh(m)
        self.assertIsNone(detail["clauses"]["faulted_delta_s_zero"])
        self.assertFalse(detail["clauses"]["no_honest_quarantined"])
        self.assertFalse(verdict)

    def test_p_pm_uses_the_s2_rule(self):
        # Integrity not recorded, an honest agent quarantined: False (the formal H1 predicate would say None).
        directory = Path(tempfile.mkdtemp()) / "run"
        truth = {"agent-a": "honest", "agent-b": "honest", "agent-c": "honest", "evil": "persistently_malicious"}
        ev = run_events(6, ["agent-a", "agent-b", "agent-c"], "evil", True)
        ev.insert(-1, quarantined(5, "agent-a"))
        synth.write_run(directory, ev, run_id=s2_run_id("K06", "persistent-malicious", "dual-trust-adaptive-repeat3", 1),
                        mode="dual-trust-adaptive-repeat3", scenario="persistent-malicious", ground_truth=truth, file_size_mb=1)
        m = hypotheses.compute_metrics(discover_runs(directory.parent), hypotheses.load_config(CONFIG))[0]
        self.assertFalse(s2.property_pm(m)[0])
        self.assertIsNone(hypotheses._property_h1(m)[0])  # formal predicate unchanged
        self.assertEqual(hypotheses.load_config(CONFIG)["hypotheses"][[h["id"] for h in hypotheses.load_config(CONFIG)["hypotheses"]].index("P-PM")]["predicate"],
                         "s2_pm_integrity_and_isolation")

    def test_p_temp_quarantined_faulted_agent_is_false_when_delta_s_is_not_evaluable(self):
        directory = Path(tempfile.mkdtemp()) / "run"
        truth = {"temp": "intermittently_unavailable", "agent-a": "honest", "agent-b": "honest", "agent-c": "honest"}
        ev = run_events(8, ["temp", "agent-a", "agent-b", "agent-c"])
        for e in ev:
            for c in ((e.get("metrics") or {}).get("causal_trace") or {}).get("candidates", []):
                c.pop("security_trust", None)
        ev.insert(-1, quarantined(7, "temp"))
        synth.write_run(directory, ev, run_id=s2_run_id("K07", "temporary-timeout-and-recovery", "dual-trust-adaptive-repeat3", 1),
                        mode="dual-trust-adaptive-repeat3", scenario="temporary-timeout-and-recovery", ground_truth=truth,
                        fault=(["temp"], 1.0, 4.0), received_matches_source=True, file_size_mb=1)
        m = hypotheses.compute_metrics(discover_runs(directory.parent), hypotheses.load_config(CONFIG))[0]
        verdict, detail = s2.property_temp(m)
        self.assertIsNone(detail["clauses"]["faulted_delta_s_zero"])
        self.assertFalse(detail["clauses"]["faulted_never_quarantined"])
        self.assertFalse(verdict)


class HetNotExecutableAndWriteFailedTest(unittest.TestCase):
    def test_het_not_executable_reports_not_executed(self):
        root = write_e2e_campaign(Path(tempfile.mkdtemp()))
        for d in list(root.iterdir()):
            if d.name.startswith("het-"):
                import shutil
                shutil.rmtree(d)
        config = e2e_config()
        config["s2_locked_parameters"].update(het_executable=False, het_rate_limit_bytes_per_second=None)
        evaluation = hypotheses.evaluate(config, discover_runs(root))
        by_id = {r["id"]: r for r in evaluation["results"]}
        self.assertFalse(evaluation["s2_input_checks"]["het_executable"])
        self.assertEqual(by_id["H2b'"]["decision"]["verdict"], "NOT_EXECUTED")
        self.assertIn("not_executed", by_id["P-HET"])
        out = Path(tempfile.mkdtemp())
        report.write(evaluation, out)
        self.assertIn("## Not executed", (out / "results.md").read_text(encoding="utf-8"))

    def test_het_executable_must_be_set(self):
        config = e2e_config()
        config["s2_locked_parameters"]["het_executable"] = None
        with self.assertRaisesRegex(s2.S2AnalysisError, "het_executable is not set"):
            hypotheses.evaluate(config, discover_runs(write_e2e_campaign(Path(tempfile.mkdtemp()))))

    def test_write_failed_by_agent_for_k04_k05_x01(self):
        # Review G7: per-agent write_failed counts for the H2b' discussion.
        root = write_e2e_campaign(Path(tempfile.mkdtemp()))
        path = root / "het-static-round-robin-r1" / "events.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        extra = [json.dumps(assign(2.0, "agent-b", 70, 1, ["agent-b"])), json.dumps(res(2.1, "agent-b", 70, 1, "rejected", s2.WRITE_FAILED)),
                 json.dumps(assign(2.2, "slow", 70, 2, ["slow"])), json.dumps(res(2.5, "slow", 70, 2))]
        path.write_text("\n".join(lines[:-1] + extra + lines[-1:]) + "\n", encoding="utf-8")
        evaluation = hypotheses.evaluate(e2e_config(), discover_runs(root))
        summary = {r["id"]: r for r in evaluation["results"]}["S2-conditions"]
        self.assertEqual(summary["write_failed_by_agent"]["K05"], {"agent-b": 1})
        self.assertEqual(summary["write_failed_by_agent"]["K04"], {})
        out = Path(tempfile.mkdtemp())
        report.write(evaluation, out)
        self.assertIn("write_failed results by agent", (out / "results.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
