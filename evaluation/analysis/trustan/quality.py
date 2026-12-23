"""Data-quality flags (not pre-registered metrics).

First-task loss: stage0 agents publish their first heartbeat
(cmd/agent/main.go:200) before creating their DeliverNew targeted JetStream
consumer (main.go:363), and the coordinator assigns on that heartbeat. A
task stored in the stream before the consumer exists is never delivered
(diagnostics/lost-delivery/README.md). The lost task costs one lease, after
which it is reassigned.

Detection, per agent, on the agent's first targeted assignment (first
assignment event with that agent_id):

  * source "agent_log" (agent-<id>.log present): lost when the agent never
    logged "processing chunk=N attempt=M" for it. The handler logs that line
    on receipt, before fault-injection drops (main.go:251 vs 263), so an
    injected drop is not mistaken for a lost delivery.
  * source "events" (no agent log): lost when a timeout event for the same
    agent, chunk and attempt exists and that agent sent no result for it.
    This cannot tell a lost delivery from an agent that received the task
    and dropped it, so it is a weaker signal; the source is reported.

Missing chunk_index means 0: the Go Event field is omitempty.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .events import Event

PROCESSING = re.compile(r"processing chunk=(\d+) attempt=(\d+)")


def _chunk(event: Event) -> int:
    return int(event.raw.get("chunk_index") or 0)


def _attempt(event: Event) -> int:
    return int(event.raw.get("attempt") or 0)


@dataclass
class LostTask:
    agent: str
    chunk: int
    attempt: int
    assigned_at: datetime
    timed_out_at: datetime | None


@dataclass
class FirstTaskLoss:
    source: str  # "agent_log", "events"
    lost: list[LostTask] = field(default_factory=list)
    # Assignment to lease timeout of the lost task(s), longest one.
    lost_wait_seconds: float | None = None
    # Estimated delay of final completion: how much later the last lost
    # chunk was first completed than every other chunk (0 when the transfer
    # still had other chunks in flight; None when it never completed).
    extra_delay_seconds: float | None = None

    @property
    def occurred(self) -> bool:
        return bool(self.lost)

    @property
    def agents(self) -> list[str]:
        return sorted({t.agent for t in self.lost})


def _agent_logs(directory: Path) -> dict[str, set[tuple[int, int]]]:
    logs = {}
    for path in Path(directory).glob("agent-*.log"):
        logs[path.stem[len("agent-"):]] = {(int(c), int(a)) for c, a in PROCESSING.findall(path.read_text(errors="replace"))}
    return logs


def first_task_loss(events: list[Event], directory: Path | None = None) -> FirstTaskLoss:
    logs = _agent_logs(directory) if directory is not None else {}
    first: dict[str, Event] = {}
    for event in events:
        if event.type == "assignment" and event.agent_id and event.agent_id not in first:
            first[event.agent_id] = event
    use_logs = bool(logs) and all(agent in logs for agent in first)
    result = FirstTaskLoss(source="agent_log" if use_logs else "events")
    for agent, assignment in first.items():
        key = (_chunk(assignment), _attempt(assignment))
        timeout = next((e for e in events if e.type == "timeout" and e.agent_id == agent and (_chunk(e), _attempt(e)) == key), None)
        if use_logs:
            lost = key not in logs[agent]
        else:
            answered = any(e.type == "result" and e.agent_id == agent and (_chunk(e), _attempt(e)) == key for e in events)
            lost = timeout is not None and not answered
        if lost:
            result.lost.append(LostTask(agent=agent, chunk=key[0], attempt=key[1], assigned_at=assignment.time,
                                        timed_out_at=timeout.time if timeout else None))
    if not result.lost:
        return result
    waits = [(t.timed_out_at - t.assigned_at).total_seconds() for t in result.lost if t.timed_out_at]
    result.lost_wait_seconds = max(waits) if waits else None
    done: dict[int, datetime] = {}
    for event in events:
        if event.type == "result" and event.status == "completed":
            done.setdefault(_chunk(event), event.time)
    lost_chunks = {t.chunk for t in result.lost}
    if lost_chunks <= set(done) and any(e.type == "final" and e.status == "verified" for e in events):
        last_lost = max(done[c] for c in lost_chunks)
        others = [when for chunk, when in done.items() if chunk not in lost_chunks]
        result.extra_delay_seconds = max(0.0, (last_lost - max(others)).total_seconds()) if others else None
    return result


# ------------------------------------------------- shared-network detection

@dataclass
class SharedNetworkDetection:
    """Whether the scheduler's correlated-failure (shared network) detection
    fired, from the decision traces: assignment
    metrics.causal_trace.shared_network_degraded (trust.go:98, the
    State.SharedNetworkDegraded flag at that decision). Cross-check: the
    final checkpoint's CorrelatedDegradationDetections counter (incremented
    on each transition into the degraded state, trust.go observeNetworkFailure)."""
    traced_rounds: int
    degraded_rounds: int
    first_degraded_seconds: float | None  # from the first assignment
    checkpoint_detections: int | None = None
    first_degraded_at: datetime | None = None

    @property
    def triggered(self) -> bool | None:
        return None if self.traced_rounds == 0 else self.degraded_rounds > 0

    @property
    def disagrees_with_checkpoint(self) -> bool:
        if self.checkpoint_detections is None or self.triggered is None:
            return False
        return self.triggered != (self.checkpoint_detections > 0)


def shared_network_detection(events: list[Event], directory: Path | None = None) -> SharedNetworkDetection:
    traced = degraded = 0
    first_assignment = first_degraded = None
    for event in events:
        if event.type != "assignment":
            continue
        if first_assignment is None:
            first_assignment = event.time
        trace = event.metrics.get("causal_trace") or {}
        if "shared_network_degraded" not in trace:
            continue
        traced += 1
        if trace.get("shared_network_degraded") is True:
            degraded += 1
            if first_degraded is None:
                first_degraded = event.time
    result = SharedNetworkDetection(traced_rounds=traced, degraded_rounds=degraded,
                                    first_degraded_seconds=(first_degraded - first_assignment).total_seconds() if first_degraded else None,
                                    first_degraded_at=first_degraded)
    if directory is not None:
        path = Path(directory) / "checkpoint.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            value = (data.get("state") or data).get("CorrelatedDegradationDetections")
            result.checkpoint_detections = int(value) if isinstance(value, (int, float)) else None
        except (OSError, ValueError, AttributeError):
            pass
    return result


# ------------------------------------------------ retry exhaustion

@dataclass
class RetryExhaustion:
    """Chunks that used up -max-attempts, and late results for them.

    max_attempt_failures: the final checkpoint's MaxAttemptFailures counter
    (scheduler.go retryOrFail: chunk.State = failed when Attempt >=
    MaxAttempts). late_results_for_failed_chunks: chunks that are failed in
    the checkpoint and for which the coordinator ignored a late result as
    stale (result event "ignored", "stale result ignored: ...", in any chunk
    state): an agent delivered the chunk after the coordinator had moved on,
    the precondition of coordinator_invariant_late_redelivery."""
    max_attempt_failures: int | None
    late_results_for_failed_chunks: int


def retry_exhaustion(events: list[Event], directory: Path | None = None) -> RetryExhaustion:
    stale = {int(e.raw.get("chunk_index") or 0) for e in events
             if e.type == "result" and e.status == "ignored" and "stale result" in e.reason}
    exhausted, failed = None, set()
    if directory is not None:
        try:
            data = json.loads((Path(directory) / "checkpoint.json").read_text(encoding="utf-8"))
            state = data.get("state") or data
            value = state.get("MaxAttemptFailures")
            exhausted = int(value) if isinstance(value, (int, float)) else None
            failed = {int(i) for i, c in (state.get("Chunks") or {}).items() if isinstance(c, dict) and c.get("State") == "failed"}
        except (OSError, ValueError, AttributeError):
            pass
    return RetryExhaustion(max_attempt_failures=exhausted, late_results_for_failed_chunks=len(stale & failed))
