"""Reading coordinator events.jsonl files.

Field names follow the stage0 code (91402b2):
  * internal/metrics/events.go `Event`: timestamp, type, agent_id, status,
    reason, chunk_index, attempt, metrics, ...
  * cmd/coordinator/main.go emits the event types used here:
      session_lifecycle (reason "coordinator_started")  main.go:354
      assignment  metrics.decision / metrics.causal_trace  main.go:933
      result      status completed|rejected|failed|ignored main.go:572
      timeout                                          main.go:487
      agent_state_transition status=<to state>, metrics.from/to/
          security_trust/operational_reliability       main.go:575
      quarantine  metrics.penalty                      main.go:580
      final       status "verified"                     main.go:624
  * internal/scheduler/trust.go `CausalDecisionTrace.candidates[]`
    (`CandidateDecision`: agent_id, state, security_trust,
    operational_reliability, eligible, ...).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable


class EvidenceError(Exception):
    """events.jsonl is missing, empty or not parseable (evidence failure)."""


def parse_time(value: str | None) -> datetime | None:
    """Parse Go RFC 3339 (nanosecond) timestamps into aware datetimes."""
    if not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # Python accepts at most 6 fractional digits.
    if "." in text:
        head, rest = text.split(".", 1)
        digits = ""
        i = 0
        while i < len(rest) and rest[i].isdigit():
            digits += rest[i]
            i += 1
        text = head + "." + (digits[:6].ljust(6, "0")) + rest[i:]
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


@dataclass
class Event:
    index: int
    time: datetime
    type: str
    agent_id: str
    status: str
    reason: str
    metrics: dict
    raw: dict


def load_events(path: str | Path) -> list[Event]:
    """Load events in file order. Raises EvidenceError on any defect, because
    a partially written evidence file must not be analysed as data."""
    path = Path(path)
    if not path.is_file():
        raise EvidenceError(f"missing events file: {path}")
    events: list[Event] = []
    with path.open("r", encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError as exc:
                raise EvidenceError(f"{path}:{number}: invalid JSON ({exc.msg})") from exc
            if not isinstance(raw, dict) or "type" not in raw:
                raise EvidenceError(f"{path}:{number}: not an event object")
            when = parse_time(raw.get("timestamp"))
            if when is None:
                raise EvidenceError(f"{path}:{number}: missing timestamp")
            events.append(Event(
                index=len(events), time=when, type=str(raw.get("type") or ""),
                agent_id=str(raw.get("agent_id") or ""), status=str(raw.get("status") or ""),
                reason=str(raw.get("reason") or ""), metrics=raw.get("metrics") or {}, raw=raw,
            ))
    if not events:
        raise EvidenceError(f"empty events file: {path}")
    return events


def of_type(events: Iterable[Event], kind: str) -> list[Event]:
    return [e for e in events if e.type == kind]


def candidate_records(events: Iterable[Event]):
    """Yield (event, candidate) for every assignment candidate record.

    Source: assignment event metrics.causal_trace.candidates[]
    (cmd/coordinator/main.go:930-933, scheduler.CausalDecisionTrace)."""
    for event in events:
        if event.type != "assignment":
            continue
        trace = event.metrics.get("causal_trace") or {}
        for candidate in trace.get("candidates") or []:
            if isinstance(candidate, dict) and candidate.get("agent_id"):
                yield event, candidate
