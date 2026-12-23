import tempfile
import unittest
from pathlib import Path

from tests import synth
from trustan.events import load_events
import json

from trustan.quality import first_task_loss, shared_network_detection


def run_dir(events, logs=None):
    directory = Path(tempfile.mkdtemp())
    synth.write_run(directory, events)
    for agent, text in (logs or {}).items():
        (directory / f"agent-{agent}.log").write_text(text)
    return directory, load_events(directory / "events.jsonl")


def transfer(lost=True):
    """a's first task (chunk 0, no chunk_index field: omitempty) is lost and
    reassigned to b; b's first task (chunk 1) is fine."""
    events = [synth.start(0),
              synth.assignment(0.1, "a", [("a", 1, 1)], attempt=1),
              synth.assignment(0.2, "b", [("a", 1, 1), ("b", 1, 1)], chunk_index=1, attempt=1),
              synth.result(0.5, "b", chunk_index=1, attempt=1),
              synth.assignment(0.6, "a", [("a", 1, 1), ("b", 1, 1)], chunk_index=2, attempt=1),
              synth.result(0.9, "a", chunk_index=2, attempt=1)]
    if lost:
        events += [synth.timeout(2.1, "a", attempt=1), synth.assignment(2.1, "b", [("a", 1, 1), ("b", 1, 1)], attempt=2),
                   synth.result(2.4, "b", attempt=2)]
    else:
        events.append(synth.result(0.4, "a", attempt=1))
    return events + [synth.final(2.5 if lost else 1.0)]


class FirstTaskLossTest(unittest.TestCase):
    def test_agent_log_source(self):
        directory, events = run_dir(transfer(), {"a": "agent=a processing chunk=2 attempt=1\n", "b": "agent=b processing chunk=1 attempt=1\nagent=b processing chunk=0 attempt=2\n"})
        loss = first_task_loss(events, directory)
        self.assertEqual((loss.source, loss.occurred, loss.agents), ("agent_log", True, ["a"]))
        self.assertEqual((loss.lost[0].chunk, loss.lost[0].attempt), (0, 1))
        self.assertAlmostEqual(loss.lost_wait_seconds, 2.0, places=6)
        # chunk 0 first completed at 2.4, every other chunk by 0.9
        self.assertAlmostEqual(loss.extra_delay_seconds, 1.5, places=6)

    def test_injected_drop_is_not_a_lost_delivery(self):
        """The agent logs "processing" before a fault-injection drop."""
        directory, events = run_dir(transfer(), {"a": "agent=a processing chunk=0 attempt=1\nagent=a dropping chunk=0 attempt=1 due to fault injection\nagent=a processing chunk=2 attempt=1\n",
                                                 "b": "agent=b processing chunk=1 attempt=1\n"})
        self.assertFalse(first_task_loss(events, directory).occurred)

    def test_events_fallback_without_logs(self):
        directory, events = run_dir(transfer())
        loss = first_task_loss(events, directory)
        self.assertEqual((loss.source, loss.agents), ("events", ["a"]))
        directory, events = run_dir(transfer(lost=False))
        clean = first_task_loss(events, directory)
        self.assertEqual((clean.occurred, clean.lost_wait_seconds, clean.extra_delay_seconds), (False, None, None))

    def test_partial_logs_fall_back_to_events(self):
        directory, events = run_dir(transfer(), {"b": "agent=b processing chunk=1 attempt=1\n"})
        self.assertEqual(first_task_loss(events, directory).source, "events")

    def test_no_extra_delay_while_other_chunks_still_run(self):
        events = transfer()[:-1] + [synth.assignment(2.2, "a", [("a", 1, 1)], chunk_index=3, attempt=1),
                                    synth.result(3.0, "a", chunk_index=3, attempt=1), synth.final(3.1)]
        directory, events = run_dir(events)
        self.assertEqual(first_task_loss(events, directory).extra_delay_seconds, 0.0)

    def test_unverified_transfer_has_no_extra_delay(self):
        directory, events = run_dir(transfer()[:-1])
        loss = first_task_loss(events, directory)
        self.assertTrue(loss.occurred)
        self.assertIsNone(loss.extra_delay_seconds)


def traced(t, degraded):
    event = synth.assignment(t, "a", [("a", 1, 1)])
    event["metrics"]["causal_trace"]["shared_network_degraded"] = degraded
    return event


class SharedNetworkDetectionTest(unittest.TestCase):
    def test_trigger_from_decision_traces_with_checkpoint_cross_check(self):
        directory, events = run_dir([synth.start(0), traced(1.0, False), traced(2.5, True), traced(3.0, True), traced(4.0, False), synth.final(5)])
        (directory / "checkpoint.json").write_text(json.dumps({"state": {"CorrelatedDegradationDetections": 1}}))
        sn = shared_network_detection(events, directory)
        self.assertEqual((sn.triggered, sn.traced_rounds, sn.degraded_rounds, sn.checkpoint_detections), (True, 4, 2, 1))
        self.assertAlmostEqual(sn.first_degraded_seconds, 1.5, places=6)
        self.assertFalse(sn.disagrees_with_checkpoint)

    def test_not_triggered_and_disagreement(self):
        directory, events = run_dir([synth.start(0), traced(1.0, False), traced(2.0, False), synth.final(3)])
        (directory / "checkpoint.json").write_text(json.dumps({"state": {"CorrelatedDegradationDetections": 2}}))
        sn = shared_network_detection(events, directory)
        self.assertEqual((sn.triggered, sn.first_degraded_seconds), (False, None))
        self.assertTrue(sn.disagrees_with_checkpoint)

    def test_without_traces_unknown(self):
        directory, events = run_dir([synth.start(0), synth.final(1)])
        self.assertIsNone(shared_network_detection(events, directory).triggered)


if __name__ == "__main__":
    unittest.main()
