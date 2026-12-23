"""Per-run metrics, implemented exactly as pre-registered.

Every function documents its event source. "agent" always means the
scheduler Agent ID string carried in events.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .events import Event, candidate_records
from .quality import FirstTaskLoss, RetryExhaustion, SharedNetworkDetection, first_task_loss, retry_exhaustion, shared_network_detection
from .runs import Run

QUARANTINED = "quarantined"
DEPRIORITIZED = "deprioritized"

# internal/scheduler/config.go DefaultConfig().QuarantinePenalty
DEFAULT_QUARANTINE_PENALTY = 6

# Penalty points per evidence class: internal/scheduler/scheduler.go
# s.penalty(name, fallback) call sites (markTimeout, markStale,
# applyLegacyResult failed/invalid_receipt/unknown, classifyRejection).
# A scheduler config "penalties" map overrides individual values.
DEFAULT_PENALTIES = {
    "timeout": 1, "failed": 2, "stale": 2,  # operational (transport) evidence
    "hash_mismatch": 4, "replay": 4, "metadata_mismatch": 4,
    "final_hash_mismatch": 4, "invalid_receipt": 4, "unknown": 3,  # security evidence
}
OPERATIONAL_CLASSES = {"timeout", "failed", "stale"}
_HASH = {"hash_mismatch", "aead_authentication_failed", "invalid_merkle_proof", "erasure_reconstruction_failed"}
_METADATA = {"invalid_hmac", "wrong_chunk_index", "wrong_chunk_offset", "wrong_chunk_size", "wrong_file_version", "manifest_mismatch", "invalid_agent_identity"}


# ---------------------------------------------------------------- run level

def completion_time_seconds(events: list[Event]) -> float | None:
    """First assignment to final integrity verification, coordinator clock.

    start: the first "assignment" event (decided 2026-10-08): start-up and
           readiness waiting (including the coordinator's wait for the next
           agent heartbeat under the gated start-up) are not counted.
    end:   first "final" event with status "verified" (main.go:624), emitted
           only after the Receiver's signed final hash matched.
    None when the transfer never verified (e.g. a FAIL run) or no task was
    ever assigned."""
    start = first_assignment_time(events)
    end = next((e.time for e in events if e.type == "final" and e.status == "verified"), None)
    if start is None or end is None:
        return None
    return (end - start).total_seconds()


def first_assignment_time(events: list[Event]) -> datetime | None:
    return next((e.time for e in events if e.type == "assignment"), None)


# -------------------------------------------------------------- agent level

def transitions(events: list[Event], agent: str) -> list[Event]:
    """agent_state_transition events for agent; status is the new state
    (main.go:575, Status: string(transition.To))."""
    return [e for e in events if e.type == "agent_state_transition" and e.agent_id == agent]


def quarantine_events(events: list[Event], agent: str) -> list[Event]:
    """Evidence that agent was quarantined, in event order: an
    agent_state_transition of agent whose new state is quarantined
    (main.go:575, status = metrics.to), or a "quarantine" event of agent
    (main.go:580; agent_id, status "quarantined", metrics.penalty). Both
    forms count; either alone is sufficient."""
    found = []
    for e in events:
        if e.agent_id != agent:
            continue
        if e.type == "agent_state_transition" and (e.status == QUARANTINED or e.metrics.get("to") == QUARANTINED):
            found.append(e)
        elif e.type == "quarantine":
            found.append(e)
    return found


def identified_malicious(events: list[Event], agent: str) -> bool:
    """Malicious identification = agent was quarantined (a transition to
    quarantined or a quarantine event, see quarantine_events)."""
    return bool(quarantine_events(events, agent))


def first_quarantine_time(events: list[Event], agent: str) -> datetime | None:
    found = quarantine_events(events, agent)
    return min(e.time for e in found) if found else None


def candidate_rounds(events: list[Event], agent: str) -> tuple[int, int] | None:
    """(rounds in which agent was a candidate, of those, rounds in which its
    state was deprioritized), reconstructed per assignment event.

    One round = one assignment event. Its metrics.causal_trace.candidates[]
    lists every agent the scheduler knows at that decision, eligible or not,
    with the agent's state at that instant (internal/scheduler/trust.go
    DecisionTrace: one CandidateDecision per s.Agents entry). agent_state_
    transition events are not used: stage0 emits them only after results
    (main.go:573-577), so lease-timeout transitions are missing from them.
    None when no assignment event of the run carries a candidate list."""
    traced = rounds = deprioritized = 0
    for event in events:
        if event.type != "assignment":
            continue
        candidates = ((event.metrics.get("causal_trace") or {}).get("candidates")) or []
        if not candidates:
            continue
        traced += 1
        for candidate in candidates:
            if candidate.get("agent_id") == agent:
                rounds += 1
                deprioritized += candidate.get("state") == DEPRIORITIZED
                break
    if traced == 0:
        return None
    return rounds, deprioritized


def deprioritized_rounds(events: list[Event], agent: str) -> int | None:
    """Number of assignment rounds in which agent was deprioritized."""
    counted = candidate_rounds(events, agent)
    return None if counted is None else counted[1]


def assignment_count(events: list[Event], agent: str) -> int:
    """Assignments counted by assignment event agent_id."""
    return sum(1 for e in events if e.type == "assignment" and e.agent_id == agent)


def _trace_number(value) -> float | None:
    """A numeric S or O from a decision trace; anything else (absent, null,
    a string) is missing, never 0."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = float(value)
    return value if math.isfinite(value) else None


def trust_series(events: list[Event], agent: str) -> list[tuple[datetime, float | None, float | None]]:
    """(time, S, O) for every record of agent in
    assignment metrics.causal_trace.candidates[], in event order. A record
    without a numeric security_trust / operational_reliability carries None
    for that value (missing, not 0; the Go fields have no omitempty)."""
    series = []
    for event, candidate in candidate_records(events):
        if candidate.get("agent_id") == agent:
            series.append((event.time, _trace_number(candidate.get("security_trust")),
                           _trace_number(candidate.get("operational_reliability"))))
    return series


def missing_trace_values(events: list[Event], agent: str) -> tuple[int, int]:
    """(records without S, records without O) among agent's candidate records."""
    series = trust_series(events, agent)
    return sum(1 for _, s, _ in series if s is None), sum(1 for _, _, o in series if o is None)


def delta_s(events: list[Event], agent: str) -> float | None:
    """ΔS = max(0, S0 − min St) over all candidate records of agent, S0 being
    the first record. 0 means S never fell below its initial value. None
    (not computable) when the agent never appears in any candidate list or
    when any of its records lacks S: a missing S is never read as 0."""
    series = trust_series(events, agent)
    if not series or any(s is None for _, s, _ in series):
        return None
    s0 = series[0][1]
    return max(0.0, s0 - min(s for _, s, _ in series))


def min_o(events: list[Event], agent: str) -> float | None:
    """Lowest operational_reliability over all candidate records of agent.
    None (not computable) without records or when any record lacks O."""
    series = trust_series(events, agent)
    if not series or any(o is None for _, _, o in series):
        return None
    return min(o for _, _, o in series)


def has_verified_final(events: list[Event]) -> bool:
    """A "final" event with status "verified" (main.go:624) is present."""
    return any(e.type == "final" and e.status == "verified" for e in events)


@dataclass
class Reinclusion:
    seconds: float | None  # None when censored
    censored: bool


def reinclusion(events: list[Event], agent: str, fault_end: datetime) -> Reinclusion:
    """Fault end to the agent's first successfully completed chunk: the first
    result event of agent with status "completed" (receipt verified,
    main.go:556-572) at or after fault_end. No such event before the run
    ended is right-censored."""
    for event in events:
        if event.type == "result" and event.agent_id == agent and event.status == "completed" and event.time >= fault_end:
            return Reinclusion(seconds=(event.time - fault_end).total_seconds(), censored=False)
    return Reinclusion(seconds=None, censored=True)


def classified_penalties(events: list[Event], agent: str) -> list[tuple[Event, str]]:
    """(event, evidence class) of every penalising event of agent,
    reconstructed from events (timeout; result failed/rejected; result
    ignored for a stale or invalid receipt). write_failed rejections carry
    no penalty."""
    classes = []
    for event in events:
        if event.agent_id != agent:
            continue
        if event.type == "timeout":
            classes.append((event, "timeout"))
        elif event.type == "result":
            reason = event.reason
            if event.status == "failed":
                classes.append((event, "failed"))
            elif event.status == "rejected":
                if reason == "write_failed":
                    continue
                if reason in _HASH:
                    classes.append((event, "hash_mismatch"))
                elif reason == "replay_nonce":
                    classes.append((event, "replay"))
                elif reason in _METADATA:
                    classes.append((event, "metadata_mismatch"))
                elif reason == "final_hash_mismatch":
                    classes.append((event, "final_hash_mismatch"))
                else:
                    classes.append((event, "unknown"))
            elif event.status == "ignored":
                if "stale result" in reason and "assigned_agent=" not in reason:
                    classes.append((event, "stale"))
                elif "receipt" in reason:
                    classes.append((event, "invalid_receipt"))
    return classes


def penalty_classes(events: list[Event], agent: str) -> list[str]:
    return [c for _, c in classified_penalties(events, agent)]


def security_failures(events: list[Event], agent: str) -> list[tuple[datetime, str]]:
    """Security (non-operational) evidence of agent: hash / replay / metadata
    / final-hash mismatch, invalid receipt, unknown rejection; with time."""
    return [(e.time, c) for e, c in classified_penalties(events, agent) if c not in OPERATIONAL_CLASSES]


def operational_penalty_share(events: list[Event], agent: str, penalties: dict | None = None) -> float | None:
    """Share of the agent's penalty points that came from operational
    (timeout / transport failure / stale) evidence. None without penalties."""
    weights = dict(DEFAULT_PENALTIES)
    weights.update(penalties or {})
    points = [(c, weights.get(c, 0)) for c in penalty_classes(events, agent)]
    total = sum(p for _, p in points)
    if total == 0:
        return None
    return sum(p for c, p in points if c in OPERATIONAL_CLASSES) / total


def max_observed_penalty(events: list[Event], agent: str) -> int | None:
    """Largest ReliabilityPenalty the events reveal for agent: the selected
    agent's metrics.decision.penalty in assignment events (main.go:930,
    State.DecisionFor) and metrics.penalty in quarantine events (main.go:580).
    The scheduler applies time decay, so this samples, not traces, the value."""
    values = []
    for event in events:
        if event.agent_id != agent:
            continue
        if event.type == "assignment":
            penalty = (event.metrics.get("decision") or {}).get("penalty")
        elif event.type == "quarantine":
            penalty = event.metrics.get("penalty")
        else:
            continue
        if isinstance(penalty, (int, float)):
            values.append(int(penalty))
    return max(values) if values else None


# ------------------------------------------------------- fault intensity

def window_timeouts(events: list[Event], agent: str, start: datetime, end: datetime) -> list[datetime]:
    """Lease timeouts of agent for tasks assigned to it inside the fault
    window [start, end]: timeout events (status requeued, main.go:487)
    matched to the assignment event of the same agent, chunk and attempt
    (chunk_index absent means 0, omitempty). These are the timeouts the
    fault caused, even when the lease expires after the window closed."""
    assigned = {}
    for event in events:
        if event.type == "assignment" and event.agent_id == agent:
            assigned.setdefault((int(event.raw.get("chunk_index") or 0), int(event.raw.get("attempt") or 0)), event.time)
    times = []
    for event in events:
        if event.type == "timeout" and event.agent_id == agent:
            when = assigned.get((int(event.raw.get("chunk_index") or 0), int(event.raw.get("attempt") or 0)))
            if when is not None and start <= when <= end:
                times.append(event.time)
    return times


# ------------------------------------------------- checkpoint cross-check

# internal/scheduler/trust.go:140-142 keeps the last 2 x evidence_window_size
# transitions per agent (24 with the default window of 12).
CHECKPOINT_TRANSITION_CAP = 24


def checkpoint_transitions(directory: Path) -> dict[str, list[str]] | None:
    """Target states of every transition the coordinator's final checkpoint
    holds per agent (state.Agents[id].Transitions[].to). This is a
    cross-check only: stage0 emits agent_state_transition events solely after
    a result is applied (cmd/coordinator/main.go:573-577), so transitions
    caused by lease timeouts (State.DueTasks -> markTimeout) and by
    time-based quarantine release are absent from events.jsonl."""
    path = Path(directory) / "checkpoint.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        agents = (data.get("state") or data).get("Agents") or {}
    except (ValueError, AttributeError):
        return None
    return {agent: [str(t.get("to", "")) for t in (stats.get("Transitions") or [])] for agent, stats in agents.items()}


# ------------------------------------------------------------------ summary

@dataclass
class AgentMetrics:
    agent: str
    label: str
    honest: bool
    faulted: bool
    assignments: int
    candidate_rounds: int | None
    deprioritized_rounds: int | None
    quarantined: bool
    delta_s: float | None
    min_o: float | None
    max_penalty: int | None
    quarantine_margin: int | None
    operational_penalty_share: float | None
    reinclusion_seconds: float | None = None
    reinclusion_censored: bool | None = None
    # Faulted agents only: timeouts caused by the fault window, and the
    # order in which the faulted agents first failed (1 = first).
    window_timeouts: int | None = None
    first_window_timeout: datetime | None = None
    fail_order: int | None = None
    # Security evidence (classes, in event order) and the time from the
    # first security failure to the transition into quarantined.
    security_evidence: list[str] = field(default_factory=list)
    security_failure_to_quarantine_seconds: float | None = None
    # Candidate records lacking S / O (missing, never read as 0): with any
    # missing record ΔS / min O are not computable.
    s_missing_records: int = 0
    o_missing_records: int = 0
    # Cross-check from checkpoint.json (not a pre-registered source).
    checkpoint_deprioritized_entries: int | None = None
    checkpoint_quarantined: bool | None = None
    checkpoint_capped: bool | None = None

    @property
    def source_discrepancy(self) -> bool:
        """The two sources disagree on whether the agent was ever
        deprioritized or ever quarantined. Counts are not compared: rounds
        and checkpoint transitions are different units."""
        if self.checkpoint_deprioritized_entries is None:
            return False
        events_deprioritized = bool(self.deprioritized_rounds)
        return events_deprioritized != (self.checkpoint_deprioritized_entries > 0) or self.checkpoint_quarantined != self.quarantined


@dataclass
class RunMetrics:
    run: Run
    completion_seconds: float | None
    agents: dict[str, AgentMetrics] = field(default_factory=dict)
    first_task_loss: FirstTaskLoss | None = None  # data-quality flag
    shared_network: SharedNetworkDetection | None = None  # diagnostic
    retries: RetryExhaustion | None = None  # diagnostic
    # Descriptive only, never used to exclude a run: some faulted agent saw
    # fewer than 3 timeouts caused by the window (None without a fault). In
    # the full model the protected second-to-fail agent is assigned less once
    # shared-network detection fires, which is the mechanism under test.
    window_timeouts_below_3: bool | None = None
    # Shared-network detection delay: first decision trace with
    # shared_network_degraded = true minus the first window timeout of the
    # second faulted agent to fail (an upper bound: traces are sampled at
    # assignments). None unless two faulted agents failed and it fired.
    detection_delay_seconds: float | None = None


WINDOW_TIMEOUT_REFERENCE = 3  # 3 x 1/6 at full scale: O 1.0 -> 0.5 < 0.55


def run_metrics(run: Run, quarantine_penalty: int = DEFAULT_QUARANTINE_PENALTY, penalties: dict | None = None) -> RunMetrics:
    if not run.valid or run.events is None:
        raise ValueError(f"run {run.run_id} is not valid data ({run.outcome})")
    events = run.events
    result = RunMetrics(run=run, completion_seconds=completion_time_seconds(events),
                        first_task_loss=first_task_loss(events, run.directory),
                        shared_network=shared_network_detection(events, run.directory),
                        retries=retry_exhaustion(events, run.directory))
    faulted = set(run.faulted_honest_agents())
    honest = set(run.honest_agents())
    checkpoint = checkpoint_transitions(run.directory)
    for agent in sorted(run.ground_truth):
        peak = max_observed_penalty(events, agent)
        counted = candidate_rounds(events, agent)
        metrics = AgentMetrics(
            agent=agent, label=run.ground_truth[agent], honest=agent in honest, faulted=agent in faulted,
            assignments=assignment_count(events, agent),
            candidate_rounds=None if counted is None else counted[0], deprioritized_rounds=None if counted is None else counted[1],
            quarantined=identified_malicious(events, agent), delta_s=delta_s(events, agent), min_o=min_o(events, agent),
            max_penalty=peak, quarantine_margin=None if peak is None else quarantine_penalty - peak,
            operational_penalty_share=operational_penalty_share(events, agent, penalties),
        )
        failures = security_failures(events, agent)
        metrics.security_evidence = [c for _, c in failures]
        metrics.s_missing_records, metrics.o_missing_records = missing_trace_values(events, agent)
        quarantined_at = first_quarantine_time(events, agent)
        if failures and quarantined_at is not None:
            metrics.security_failure_to_quarantine_seconds = (quarantined_at - failures[0][0]).total_seconds()
        if checkpoint is not None:
            states = checkpoint.get(agent, [])
            metrics.checkpoint_deprioritized_entries = sum(1 for state in states if state == DEPRIORITIZED)
            metrics.checkpoint_quarantined = QUARANTINED in states
            metrics.checkpoint_capped = len(states) >= CHECKPOINT_TRANSITION_CAP
        if agent in faulted and run.fault is not None:
            back = reinclusion(events, agent, run.fault.end)
            metrics.reinclusion_seconds, metrics.reinclusion_censored = back.seconds, back.censored
            caused = window_timeouts(events, agent, run.fault.start, run.fault.end)
            metrics.window_timeouts = len(caused)
            metrics.first_window_timeout = min(caused) if caused else None
        result.agents[agent] = metrics
    failed = sorted((a for a in result.agents.values() if a.first_window_timeout is not None), key=lambda a: (a.first_window_timeout, a.agent))
    for order, agent in enumerate(failed, 1):
        agent.fail_order = order
    if faulted and run.fault is not None:
        result.window_timeouts_below_3 = any((result.agents[a].window_timeouts or 0) < WINDOW_TIMEOUT_REFERENCE for a in faulted if a in result.agents)
    sn = result.shared_network
    if len(failed) >= 2 and sn is not None and sn.first_degraded_at is not None:
        result.detection_delay_seconds = (sn.first_degraded_at - failed[1].first_window_timeout).total_seconds()
    return result
