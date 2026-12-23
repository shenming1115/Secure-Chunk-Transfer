import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import classify_failure  # noqa: E402

INVARIANT = "2026/10/08 02:29:53 runtime invariant violation: final verification set with only 255/256 completed chunks\n"
STALE = "2026/10/08 02:29:42 STALE/FAILED result ignored chunk=58 agent=a attempt=2 err=stale result ignored: chunk=58 result_attempt=2 current_attempt=2 state=pending\n"


def run_dir(log="", failed=(58,), ledger=(57, 58)):
    d = Path(tempfile.mkdtemp())
    (d / "coordinator.log").write_text(log)
    (d / "checkpoint.json").write_text(json.dumps({"state": {"Chunks": {str(i): {"State": "failed"} for i in failed}}}))
    (d / "received.bin.ledger.json").write_text(json.dumps({"sessions": {"s": {"completed": {str(i): {} for i in ledger}}}}))
    return d


class ClassifyFailureTest(unittest.TestCase):
    def test_late_redelivery(self):
        self.assertEqual(classify_failure.classify(run_dir(STALE + INVARIANT), 1), "coordinator_invariant_late_redelivery")

    def test_needs_all_three_pieces_of_evidence(self):
        self.assertEqual(classify_failure.classify(run_dir(INVARIANT), 1), "coordinator_invariant_other")  # no late result
        self.assertEqual(classify_failure.classify(run_dir(STALE + INVARIANT, ledger=(57,)), 1), "coordinator_invariant_other")  # receiver lacks it
        self.assertEqual(classify_failure.classify(run_dir(STALE + INVARIANT, failed=()), 1), "coordinator_invariant_other")  # not failed

    def test_other_reasons(self):
        self.assertEqual(classify_failure.classify(run_dir(STALE), 124), "budget_exceeded")
        self.assertEqual(classify_failure.classify(run_dir(""), 0), "output_mismatch")
        self.assertEqual(classify_failure.classify(run_dir("panic\n"), 2), "coordinator_exit_2")
        self.assertEqual(classify_failure.classify(run_dir("runtime invariant violation: agent x state/legacy quarantine flags disagree\n"), 1),
                         "coordinator_invariant_other")


if __name__ == "__main__":
    unittest.main()
