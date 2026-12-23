import tempfile
import unittest
from pathlib import Path

from tests import synth
from trustan import metrics
from trustan.events import EvidenceError, load_events, parse_time
from trustan.runs import load_run


def load(events):
    directory = Path(tempfile.mkdtemp())
    synth.write_run(directory, events)
    return load_events(directory / "events.jsonl")


class EventParsingTest(unittest.TestCase):
    def test_parses_go_nanosecond_timestamps(self):
        when = parse_time("2026-10-07T23:30:58.760520384Z")
        self.assertEqual((when.second, when.microsecond, when.utcoffset().total_seconds()), (58, 760520, 0))
        self.assertEqual(parse_time("2026-10-07T23:30:58Z").microsecond, 0)
        self.assertIsNone(parse_time(None))

    def test_rejects_defective_evidence(self):
        directory = Path(tempfile.mkdtemp())
        with self.assertRaises(EvidenceError):
            load_events(directory / "missing.jsonl")
        (directory / "empty.jsonl").write_text("\n")
        with self.assertRaises(EvidenceError):
            load_events(directory / "empty.jsonl")
        (directory / "torn.jsonl").write_text('{"type":"result","timestamp":"2026-01-01T00:00:00Z"}\n{"type":"res')
        with self.assertRaises(EvidenceError):
            load_events(directory / "torn.jsonl")
        (directory / "notime.jsonl").write_text('{"type":"result"}\n')
        with self.assertRaises(EvidenceError):
            load_events(directory / "notime.jsonl")


class CompletionTimeTest(unittest.TestCase):
    def test_first_assignment_to_verified_final(self):
        """Start-up and readiness waiting before the first assignment are excluded."""
        events = load([synth.start(1.0), synth.assignment(1.5, "a", [("a", 1, 1)]), synth.assignment(2.0, "a", [("a", 1, 1)]), synth.final(9.25)])
        self.assertAlmostEqual(metrics.completion_time_seconds(events), 7.75, places=6)

    def test_no_assignment_means_no_completion_time(self):
        events = load([synth.start(1.0), synth.start(5.0), synth.final(11.0)])
        self.assertIsNone(metrics.completion_time_seconds(events))

    def test_unverified_transfer_has_no_completion_time(self):
        events = load([synth.start(0), synth.event("final", 3.0, status="failed")])
        self.assertIsNone(metrics.completion_time_seconds(events))

    def test_falls_back_to_first_event_without_start(self):
        events = load([synth.assignment(2.0, "a", [("a", 1, 1)]), synth.final(5.0)])
        self.assertAlmostEqual(metrics.completion_time_seconds(events), 3.0, places=6)


class AgentMetricTest(unittest.TestCase):
    def setUp(self):
        self.events = load([
            synth.start(0),
            synth.assignment(1, "evil", [("evil", 1.0, 1.0), ("good", 1.0, 1.0)]),
            synth.assignment(2, "good", [("evil", 0.6, 1.0), ("good", 1.0, 0.9)], penalty=0),
            synth.transition(2.1, "evil", "healthy", "deprioritized", s=0.6),
            synth.assignment(3, "evil", [("evil", 0.33, 1.0, "deprioritized"), ("good", 1.0, 0.7)], penalty=4),
            synth.transition(3.1, "evil", "deprioritized", "quarantined", s=0.23),
            synth.quarantine(3.2, "evil", 8),
            synth.transition(4.0, "good", "healthy", "deprioritized"),
            synth.transition(5.0, "good", "deprioritized", "healthy"),
            synth.transition(6.0, "good", "healthy", "deprioritized"),
            synth.assignment(7, "good", [("evil", 0.23, 1.0, "quarantined"), ("good", 1.0, 0.95)]),
            synth.final(8),
        ])

    def test_malicious_identification_is_transition_to_quarantined(self):
        self.assertTrue(metrics.identified_malicious(self.events, "evil"))
        self.assertFalse(metrics.identified_malicious(self.events, "good"))

    def test_quarantine_event_alone_counts(self):
        """Either form identifies the agent: a "quarantine" event (agent_id,
        status quarantined; the real stage0 layout) without a transition."""
        only_event = load([synth.quarantine(1, "x", 6), synth.transition(2, "y", "healthy", "deprioritized")])
        self.assertTrue(metrics.identified_malicious(only_event, "x"))
        self.assertFalse(metrics.identified_malicious(only_event, "y"))
        self.assertEqual(metrics.first_quarantine_time(only_event, "x"), only_event[0].time)

    def test_transition_alone_counts_and_first_time_is_the_earliest_form(self):
        only_transition = load([synth.transition(1, "x", "deprioritized", "quarantined")])
        self.assertTrue(metrics.identified_malicious(only_transition, "x"))
        both = load([synth.quarantine(1.0, "x", 8), synth.transition(1.5, "x", "deprioritized", "quarantined")])
        self.assertEqual(metrics.first_quarantine_time(both, "x"), both[0].time)
        # another agent's quarantine event does not count
        self.assertFalse(metrics.identified_malicious(both, "z"))

    def test_deprioritized_rounds_come_from_candidate_states(self):
        # evil is deprioritized in one assignment round (t=3).
        self.assertEqual(metrics.candidate_rounds(self.events, "evil"), (4, 1))
        self.assertEqual(metrics.deprioritized_rounds(self.events, "evil"), 1)
        # good has two agent_state_transition events into deprioritized but
        # is never deprioritized in any assignment round: transitions are
        # not counted.
        self.assertEqual(metrics.deprioritized_rounds(self.events, "good"), 0)
        self.assertEqual(metrics.candidate_rounds(self.events, "nobody"), (0, 0))

    def test_every_deprioritized_round_counts(self):
        events = load([synth.assignment(i, "n", [("t", 1, 0.4, "deprioritized"), ("n", 1, 1)]) for i in range(5)]
                      + [synth.assignment(5, "t", [("t", 1, 0.8, "healthy"), ("n", 1, 1)]),
                         synth.assignment(6, "n", [("n", 1, 1)])])  # t absent from the list
        self.assertEqual(metrics.candidate_rounds(events, "t"), (6, 5))

    def test_no_candidate_traces_means_no_value(self):
        untraced = synth.event("assignment", 1, agent="a", metrics={"decision": {"agent_id": "a"}})
        self.assertIsNone(metrics.deprioritized_rounds(load([synth.start(0), untraced, synth.final(2)]), "a"))

    def test_assignment_count_by_agent_id(self):
        self.assertEqual(metrics.assignment_count(self.events, "evil"), 2)
        self.assertEqual(metrics.assignment_count(self.events, "good"), 2)
        self.assertEqual(metrics.assignment_count(self.events, "nobody"), 0)

    def test_delta_s_uses_every_candidate_record(self):
        self.assertAlmostEqual(metrics.delta_s(self.events, "evil"), 1.0 - 0.23)
        self.assertEqual(metrics.delta_s(self.events, "good"), 0.0)
        self.assertIsNone(metrics.delta_s(self.events, "nobody"))

    def test_delta_s_is_relative_to_first_record_and_never_negative(self):
        events = load([synth.assignment(1, "a", [("a", 0.8, 1)]), synth.assignment(2, "a", [("a", 0.9, 1)]), synth.assignment(3, "a", [("a", 0.7, 1)])])
        self.assertAlmostEqual(metrics.delta_s(events, "a"), 0.1)
        rising = load([synth.assignment(1, "a", [("a", 0.8, 1)]), synth.assignment(2, "a", [("a", 0.9, 1)])])
        self.assertEqual(metrics.delta_s(rising, "a"), 0.0)

    def test_min_o(self):
        self.assertAlmostEqual(metrics.min_o(self.events, "good"), 0.7)
        self.assertEqual(metrics.min_o(self.events, "evil"), 1.0)

    def test_penalty_samples_and_margin(self):
        self.assertEqual(metrics.max_observed_penalty(self.events, "evil"), 8)
        self.assertEqual(metrics.max_observed_penalty(self.events, "good"), 0)


class ReinclusionTest(unittest.TestCase):
    def test_first_completed_chunk_after_fault_end(self):
        events = load([synth.result(1, "t"), synth.timeout(3, "t"), synth.result(4, "t", "failed"),
                       synth.result(6, "t", "rejected", "hash_mismatch"), synth.result(7.5, "t"), synth.result(9, "t")])
        fault_end = parse_time(synth.ts(5.0))
        back = metrics.reinclusion(events, "t", fault_end)
        self.assertFalse(back.censored)
        self.assertAlmostEqual(back.seconds, 2.5, places=6)

    def test_never_reincluded_is_censored(self):
        events = load([synth.result(1, "t"), synth.result(6, "t", "failed")])
        back = metrics.reinclusion(events, "t", parse_time(synth.ts(5.0)))
        self.assertTrue(back.censored)
        self.assertIsNone(back.seconds)


class PenaltyShareTest(unittest.TestCase):
    def test_operational_share_uses_configured_weights(self):
        events = load([synth.timeout(1, "h"), synth.timeout(2, "h"), synth.result(3, "h", "failed"),
                       synth.result(4, "h", "rejected", "hash_mismatch"), synth.result(5, "h", "rejected", "write_failed"),
                       synth.result(6, "h", "ignored", "stale result ignored: chunk=1 result_attempt=1 current_attempt=2 state=pending")])
        self.assertEqual(sorted(metrics.penalty_classes(events, "h")), ["failed", "hash_mismatch", "stale", "timeout", "timeout"])
        # operational 1+1+2+2 = 6, security 4
        self.assertAlmostEqual(metrics.operational_penalty_share(events, "h"), 0.6)
        self.assertAlmostEqual(metrics.operational_penalty_share(events, "h", {"hash_mismatch": 6}), 0.5)

    def test_identity_mismatch_and_duplicates_are_not_stale_penalties(self):
        events = load([synth.result(1, "h", "ignored", "stale result ignored: chunk=1 assigned_agent=x result_agent=h"),
                       synth.result(2, "h", "ignored", "duplicate result ignored: k")])
        self.assertEqual(metrics.penalty_classes(events, "h"), [])
        self.assertIsNone(metrics.operational_penalty_share(events, "h"))

    def test_invalid_receipt_is_security_evidence(self):
        events = load([synth.result(1, "h", "ignored", "invalid receiver receipt"), synth.timeout(2, "h")])
        self.assertAlmostEqual(metrics.operational_penalty_share(events, "h"), 1 / 5)


class RunMetricsTest(unittest.TestCase):
    def test_run_metrics_combine_definitions(self):
        directory = Path(tempfile.mkdtemp())
        synth.write_run(directory, [
            synth.start(0), synth.assignment(1, "t", [("t", 1, 1), ("n", 1, 1)], penalty=1),
            synth.timeout(3, "t"), synth.transition(3.1, "t", "healthy", "deprioritized", o=0.5),
            synth.assignment(4, "n", [("t", 1, 0.5, "deprioritized"), ("n", 1, 1)]),
            synth.result(8, "t"), synth.final(9)],
            scenario="temporary-timeout-recovery", ground_truth={"t": "intermittently-unavailable", "n": "honest"},
            fault=(["t"], 2.0, 6.0))
        m = metrics.run_metrics(load_run(directory))
        self.assertAlmostEqual(m.completion_seconds, 8.0, places=6)  # first assignment at 1 s
        t = m.agents["t"]
        self.assertEqual((t.honest, t.faulted, t.assignments, t.candidate_rounds, t.deprioritized_rounds, t.quarantined), (True, True, 1, 2, 1, False))
        self.assertEqual((t.delta_s, t.min_o, t.max_penalty, t.quarantine_margin), (0.0, 0.5, 1, 5))
        self.assertAlmostEqual(t.reinclusion_seconds, 2.0, places=6)
        self.assertFalse(t.reinclusion_censored)
        self.assertIsNone(m.agents["n"].reinclusion_censored)

    def test_incomplete_runs_are_not_measured(self):
        directory = Path(tempfile.mkdtemp())
        synth.write_run(directory, [synth.start(0)], outcome="INCOMPLETE", reason="teardown_failure")
        with self.assertRaises(ValueError):
            metrics.run_metrics(load_run(directory))


class CheckpointCrossCheckTest(unittest.TestCase):
    def test_checkpoint_transitions_reported_as_discrepancy(self):
        import json
        directory = Path(tempfile.mkdtemp())
        synth.write_run(directory, [synth.start(0), synth.assignment(1, "t", [("t", 1, 1)]), synth.final(3)],
                        ground_truth={"t": "intermittently_unavailable"})
        state = {"state": {"Agents": {"t": {"Transitions": [{"to": "deprioritized"}, {"to": "healthy"}]}}}}
        (directory / "checkpoint.json").write_text(json.dumps(state))
        m = metrics.run_metrics(load_run(directory)).agents["t"]
        self.assertEqual((m.deprioritized_rounds, m.checkpoint_deprioritized_entries, m.checkpoint_capped), (0, 1, False))
        self.assertTrue(m.source_discrepancy)

    def test_agreement_on_ever_deprioritized_and_cap_flag(self):
        import json
        directory = Path(tempfile.mkdtemp())
        synth.write_run(directory, [synth.start(0)] + [synth.assignment(i + 1, "n", [("t", 1, 0.4, "deprioritized"), ("n", 1, 1)]) for i in range(3)] + [synth.final(9)],
                        ground_truth={"t": "intermittently_unavailable", "n": "honest"})
        moves = [{"to": "deprioritized"}, {"to": "healthy"}] * (metrics.CHECKPOINT_TRANSITION_CAP // 2)
        (directory / "checkpoint.json").write_text(json.dumps({"state": {"Agents": {"t": {"Transitions": moves}}}}))
        m = metrics.run_metrics(load_run(directory)).agents["t"]
        # 3 rounds vs 12 transitions: different units, both say "deprioritized".
        self.assertEqual((m.deprioritized_rounds, m.checkpoint_deprioritized_entries, m.checkpoint_capped), (3, 12, True))
        self.assertFalse(m.source_discrepancy)

    def test_without_checkpoint_no_discrepancy(self):
        directory = Path(tempfile.mkdtemp())
        synth.write_run(directory, [synth.start(0), synth.final(3)], ground_truth={"t": "honest"})
        m = metrics.run_metrics(load_run(directory)).agents["t"]
        self.assertIsNone(m.checkpoint_deprioritized_entries)
        self.assertFalse(m.source_discrepancy)


class FaultIntensityTest(unittest.TestCase):
    """Window timeouts, failure order, intensity flag and detection delay."""

    def run_with(self, timeouts_a, timeouts_b, degraded_at=None):
        events = [synth.start(0), synth.assignment(0.5, "n", [("a", 1, 1), ("b", 1, 1), ("n", 1, 1)], chunk_index=50, attempt=1)]
        chunk = 0
        for agent, times in (("a", timeouts_a), ("b", timeouts_b)):
            for assigned, expired in times:
                chunk += 1
                events.append(synth.assignment(assigned, agent, [("a", 1, 1), ("b", 1, 1)], chunk_index=chunk, attempt=1))
                events.append(synth.timeout(expired, agent, chunk_index=chunk, attempt=1))
        # a timeout of a task assigned before the window: not caused by the fault
        events += [synth.assignment(1.0, "a", [("a", 1, 1)], chunk_index=99, attempt=1), synth.timeout(3.0, "a", chunk_index=99, attempt=1)]
        if degraded_at is not None:
            trace = synth.assignment(degraded_at, "n", [("n", 1, 1)])
            trace["metrics"]["causal_trace"]["shared_network_degraded"] = True
            events.append(trace)
        events.sort(key=lambda e: e["timestamp"])
        events.append(synth.final(20))
        directory = Path(tempfile.mkdtemp())
        synth.write_run(directory, events, scenario="shared-network-malicious-control",
                        ground_truth={"a": "intermittently_unavailable", "b": "intermittently_unavailable", "n": "honest"}, fault=(["a", "b"], 2.0, 8.0))
        return metrics.run_metrics(load_run(directory))

    def test_counts_order_and_rule(self):
        # a: 3 window timeouts (one expiring after the window closed); b: 2
        m = self.run_with([(2.0, 4.0), (4.5, 6.5), (7.9, 9.9)], [(2.2, 4.2), (4.6, 6.6)], degraded_at=4.5)
        a, b = m.agents["a"], m.agents["b"]
        self.assertEqual((a.window_timeouts, b.window_timeouts), (3, 2))
        self.assertEqual((a.fail_order, b.fail_order, m.agents["n"].fail_order), (1, 2, None))
        self.assertTrue(m.window_timeouts_below_3)  # b has 2
        # second agent to fail first timed out at 4.2; detection seen at 4.5
        self.assertAlmostEqual(m.detection_delay_seconds, 0.3, places=6)

    def test_rule_met_and_no_detection(self):
        m = self.run_with([(2.0, 4.0), (4.5, 6.5), (6.6, 8.6)], [(2.2, 4.2), (4.6, 6.6), (6.7, 8.7)])
        self.assertFalse(m.window_timeouts_below_3)
        self.assertIsNone(m.detection_delay_seconds)


if __name__ == "__main__":
    unittest.main()
