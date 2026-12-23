#!/usr/bin/env python3
"""Log-only check for targeted tasks an agent never processed.

For every run directory (coordinator.log plus agent-<id>.log), compares the
coordinator's "ASSIGN chunk=N attempt=M target=<id>" lines with the agents'
"processing chunk=N attempt=M" lines and lists assignments the target agent
never started, marking the run's first ASSIGN. It needs no NATS trace, so it
can screen existing data; diagnose_lost_delivery.sh plus
lost_delivery_report.py prove the cause on traced runs.

usage: lost_task_logcheck.py RUN_DIR [RUN_DIR ...]
"""

import re
import sys
from pathlib import Path

ASSIGN = re.compile(r"ASSIGN chunk=(\d+) attempt=(\d+) target=(\S+)")
PROCESSING = re.compile(r"processing chunk=(\d+) attempt=(\d+)")


def check(directory: Path):
    """Returns [(agent, chunk, attempt, is_first_assign_of_run)] or None
    when the logs are missing."""
    log = directory / "coordinator.log"
    agents = list(directory.glob("agent-*.log"))
    if not log.is_file() or not agents:
        return None
    started = {path.stem[len("agent-"):]: {(int(c), int(a)) for c, a in PROCESSING.findall(path.read_text(errors="replace"))} for path in agents}
    missing = []
    for i, (chunk, attempt, target) in enumerate(ASSIGN.findall(log.read_text(errors="replace"))):
        if target in started and (int(chunk), int(attempt)) not in started[target]:
            missing.append((target, int(chunk), int(attempt), i == 0))
    return missing


def main(paths) -> int:
    affected = 0
    for path in paths:
        missing = check(Path(path))
        if missing is None:
            print(f"{path}: logs missing")
            continue
        affected += bool(missing)
        detail = " ".join(f"{a}:chunk{c}/attempt{n}{' (first ASSIGN of run)' if first else ''}" for a, c, n, first in missing)
        print(f"{path}: {detail or 'none'}")
    print(f"runs with a never-processed targeted task: {affected}/{len(paths)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
