#!/usr/bin/env python3
"""Failure sub-reason of a stage0 run that the orchestration marks FAIL.

FAIL is behaviour of the system under test and stays FAIL; this only names
it. Harness problems are INCOMPLETE and never reach this script.

  budget_exceeded                        coordinator killed by the budget (exit 124)
  coordinator_invariant_late_redelivery  the coordinator exited on "runtime invariant
      violation: final verification set with only N/M completed chunks" and
      at least one chunk is failed in the coordinator's checkpoint (attempts
      used up) while the receiver's ledger holds it as accepted, and the
      coordinator ignored a late result for that chunk as stale: a
      redelivered task was accepted by the receiver after the coordinator
      had moved on (docs/stage0-invariant-late-redelivery.md)
  coordinator_invariant_other            any other runtime invariant violation
  output_mismatch                        coordinator exit 0 but output != source
  coordinator_exit_<code>                anything else

usage: classify_failure.py RUN_DIR COORDINATOR_EXIT_CODE   (prints the sub-reason)
"""

import json
import re
import sys
from pathlib import Path

INVARIANT = "runtime invariant violation"
FINAL_SET = "final verification set with only"
STALE = re.compile(r"STALE/FAILED result ignored chunk=(\d+) ")


def failed_chunks(directory: Path) -> set[int]:
    try:
        data = json.loads((directory / "checkpoint.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    chunks = (data.get("state") or data).get("Chunks") or {}
    return {int(i) for i, c in chunks.items() if isinstance(c, dict) and c.get("State") == "failed"}


def ledger_chunks(directory: Path) -> set[int]:
    for path in directory.glob("*.ledger.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        accepted = set()
        for session in (data.get("sessions") or {}).values():
            accepted |= {int(i) for i in (session.get("completed") or {})}
        return accepted
    return set()


def late_redelivered_chunks(directory: Path, log: str) -> set[int]:
    """Chunks failed in the coordinator, accepted by the receiver, and with a
    late result the coordinator ignored as stale."""
    stale = {int(c) for c in STALE.findall(log)}
    return failed_chunks(directory) & ledger_chunks(directory) & stale


def classify(directory: Path, code: int, output_matches: bool | None = None) -> str:
    log = (directory / "coordinator.log").read_text(errors="replace") if (directory / "coordinator.log").is_file() else ""
    if code == 124:
        return "budget_exceeded"
    if INVARIANT in log:
        if FINAL_SET in log and late_redelivered_chunks(directory, log):
            return "coordinator_invariant_late_redelivery"
        return "coordinator_invariant_other"
    if code == 0:
        return "output_mismatch" if output_matches is not True else "unspecified"
    return f"coordinator_exit_{code}"


if __name__ == "__main__":
    print(classify(Path(sys.argv[1]), int(sys.argv[2])))
