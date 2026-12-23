"""S2 supplementary study (pre-registration S2 v0.3): per-run metrics,
property predicates, per-condition descriptive summaries and the input
checks that stop the analysis.

Additive: the formal and S1 analyses never reach this module; hypotheses.py
dispatches to it only for predicates, metrics and kinds that the formal
configurations do not use, and calls validate_inputs only for a
configuration that carries "s2_conditions".

Run-directory contract (written by the S2 orchestration, in addition to the
formal events.jsonl / run.json):
  fault-<agent>.jsonl  the Agent -fault-log (one JSON object per injection that
                       actually happened: kind, field, session_id, chunk,
                       attempt, agent_id); absent when the Agent injects nothing
  coordinator.log      the Coordinator log; its final "summary ... requeues=N"
                       line feeds the requeue identity check
  orchestration.json   s2_het_rate_bytes_per_second: the token-bucket rate
                       passed to the slow Agent (null outside HET)
"""

from __future__ import annotations

import json
import re
import statistics
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .events import Event
from .metrics import RunMetrics, transitions
from .runs import S2_RUN_ID

WRITE_FAILED = "write_failed"
SUSPICIOUS_PENALTY = 3  # scheduler.example.json suspicious_penalty
PILOT_PREFIX = "S2-PILOT-"
HET_SCENARIO = "heterogeneous-slow-honest"

# Coordinator result events with status "ignored" whose reason is one of these
# scheduler errors mean the Coordinator rejected the receipt: a detection.
# Stale and duplicate results ("stale result ignored", "duplicate result
# ignored") are not detections.
COORDINATOR_DETECTION_ERRORS = ("missing receiver receipt", "invalid receiver receipt", "receipt does not match expected chunk")

# Quarantine transition reasons (internal/scheduler) -> the rule that fired.
QUARANTINE_RULES = {
    "adaptive_security_evidence_threshold": "adaptive_two_condition",
    "authenticated_repeated_security_failures": "repeat3_gate",
    "cp1_reliability_below_0.30": "cp1_reliability",
    "cp1_reliability_still_below_0.30_after_cooldown": "cp1_reliability_requarantine",
    "fixed_security_penalty_threshold": "fixed_penalty",
    "trusted_keyring_revocation": "key_revocation",
}
PROBATION_FAILURE_PREFIX = "security_failure_during_probation"

QUARANTINED, DEPRIORITIZED, PROBATION = "quarantined", "deprioritized", "probation"


class S2AnalysisError(Exception):
    """A pre-registered consistency check failed; the analysis stops."""


def _chunk(event: Event) -> int:
    # The Coordinator's event JSON omits chunk_index 0 (omitempty).
    return int(event.raw.get("chunk_index", 0))


def _attempt(event: Event) -> int:
    return int(event.raw.get("attempt", 0))


def _bytes(event: Event) -> int:
    return int(event.raw.get("bytes", 0) or 0)


# ------------------------------------------------------------ retransmission

@dataclass
class Retransmission:
    file_bytes: int
    retransmitted_bytes_total: int
    write_failed_results: int
    write_failed_retries: int
    write_failed_retry_bytes: int
    write_failed_without_retry: int
    retransmitted_bytes_confirmatory: int
    ratio_total: float | None
    ratio_confirmatory: float | None


def _is_write_failed(event: Event) -> bool:
    return event.type == "result" and event.status == "rejected" and event.reason == WRITE_FAILED


def retransmission(events: list[Event], run_id: str, file_bytes: int) -> Retransmission:
    """Retransmitted bytes = bytes of every assignment after a chunk's first
    (attempt >= 2). The confirmatory value leaves out the retries caused
    directly by a Receiver write_failed result (Receiver concurrent-write
    limit, not scheduling): the chunk's next assignment after a
    rejected/write_failed result for attempt a, when it has attempt a+1.

    The ratio's denominator is file_bytes, the file size recorded in run.json
    (also for FAIL runs); it is required (review G8: no fallback).

    Pre-registered consistency check (reviews A7, G8), for every write_failed
    result (chunk c, attempt a), else S2AnalysisError:
      * an assignment of (c, a) precedes the result;
      * no assignment of c with an attempt above a precedes the result;
      * the next assignment of c after it, if any, has attempt a+1 (retried);
      * a write_failed never retried has no later assignment of c and occurs
        only in a run without a verified final event (the run ended). In a
        verified run every chunk completed, so an unretried write_failed,
        even at the last attempt, cannot happen there."""
    if not isinstance(file_bytes, int) or file_bytes <= 0:
        raise S2AnalysisError(f"run {run_id}: file size missing (run.json file_size_mb)")
    wf_results = wf_retries = wf_bytes = total = 0
    verified = any(e.type == "final" and e.status == "verified" for e in events)
    final_bytes = next((_bytes(e) for e in events if e.type == "final" and _bytes(e)), None)
    assignments: dict[int, list[tuple[int, int, int]]] = {}  # chunk -> [(position, attempt, bytes)]
    for position, event in enumerate(events):
        if event.type == "assignment":
            chunk, attempt, size = _chunk(event), _attempt(event), _bytes(event)
            assignments.setdefault(chunk, []).append((position, attempt, size))
            if attempt >= 2:
                total += size
    unretried = []
    for position, event in enumerate(events):
        if not _is_write_failed(event):
            continue
        wf_results += 1
        chunk, attempt = _chunk(event), _attempt(event)
        before = [a for p, a, _ in assignments.get(chunk, []) if p < position]
        if attempt not in before:
            raise S2AnalysisError(f"run {run_id}: write_failed result for chunk {chunk} attempt {attempt} without an earlier assignment of that attempt")
        if any(a > attempt for a in before):
            raise S2AnalysisError(f"run {run_id}: write_failed result for chunk {chunk} attempt {attempt} "
                                  f"after an assignment with a higher attempt ({max(before)})")
        later = [(a, size) for p, a, size in assignments.get(chunk, []) if p > position]
        if later:
            if later[0][0] != attempt + 1:
                raise S2AnalysisError(f"run {run_id}: write_failed result for chunk {chunk} attempt {attempt} "
                                      f"followed by an assignment with attempt {later[0][0]}, not {attempt + 1}")
            wf_retries += 1
            wf_bytes += later[0][1]
            continue
        if verified:
            raise S2AnalysisError(f"run {run_id}: write_failed result for chunk {chunk} attempt {attempt} never retried "
                                  f"in a run with a verified final event")
        unretried.append((chunk, attempt))
    if wf_retries + len(unretried) != wf_results:
        raise S2AnalysisError(f"run {run_id}: write_failed retries ({wf_retries}) + unretried ({len(unretried)}) != write_failed results ({wf_results})")
    if final_bytes is not None and final_bytes != file_bytes:
        raise S2AnalysisError(f"run {run_id}: final event bytes {final_bytes} differ from run.json file size {file_bytes}")
    confirmatory = total - wf_bytes
    return Retransmission(file_bytes, total, wf_results, wf_retries, wf_bytes, len(unretried), confirmatory,
                          total / file_bytes, confirmatory / file_bytes)


def run_json_file_bytes(directory: Path | None) -> int | None:
    """File size from run.json file_size_mb (MiB), the denominator of the
    retransmission ratio (review B12); None when unavailable, which
    retransmission() rejects (review G8)."""
    if directory is None or not (Path(directory) / "run.json").is_file():
        return None
    value = json.loads((Path(directory) / "run.json").read_text(encoding="utf-8-sig")).get("file_size_mb")
    return int(value) << 20 if isinstance(value, int) and not isinstance(value, bool) else None


# ------------------------------------------------------- requeue identity

SUMMARY_REQUEUES = re.compile(r"\bsummary total=\d+.*?\brequeues=(\d+)")


def requeue_identity(events: list[Event], directory: Path | None) -> dict:
    """requeues (Coordinator summary line) = lease timeouts + write_failed
    results. holds is None when coordinator.log or its summary is missing."""
    timeouts = sum(1 for e in events if e.type == "timeout")
    write_failed = sum(1 for e in events if e.type == "result" and e.status == "rejected" and e.reason == WRITE_FAILED)
    requeues = None
    log = Path(directory) / "coordinator.log" if directory else None
    if log is not None and log.is_file():
        for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
            match = SUMMARY_REQUEUES.search(line)
            if match:
                requeues = int(match.group(1))
    holds = None if requeues is None else requeues == timeouts + write_failed
    return {"requeues": requeues, "timeouts": timeouts, "write_failed": write_failed, "holds": holds}


# ------------------------------------------------------------- detection

def fault_injections(directory: Path | None) -> list[dict] | None:
    """Every injection recorded by the Agents' -fault-log files
    (fault-<agent>.jsonl). None when the run directory has no fault log."""
    if directory is None:
        return None
    files = sorted(Path(directory).glob("fault-*.jsonl"))
    if not files:
        return None
    out = []
    for path in files:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise S2AnalysisError(f"{path}:{number}: invalid fault-log line: {exc}") from exc
            # Review A8: a record that cannot be matched to its task is an
            # evidence error, never an "undetermined" injection.
            for key in ("chunk", "attempt"):
                if not isinstance(record.get(key), int) or isinstance(record.get(key), bool) or record[key] < 0:
                    raise S2AnalysisError(f"{path}:{number}: fault-log record without a valid {key}")
            if not isinstance(record.get("agent_id"), str) or not record["agent_id"] or not record.get("kind"):
                raise S2AnalysisError(f"{path}:{number}: fault-log record without agent_id or kind")
            out.append(record)
    return out


@dataclass
class Detection:
    """Per-run detection outcome of the recorded injections (reviews A8, F3).
    detected: the Receiver rejected the upload, or the Coordinator rejected
    its receipt. missed: the result was accepted (status completed). Every
    other outcome leaves the Receiver's verdict unknown and is undetermined,
    counted by reason: write_failed_collision, no_result, failed (upload
    error, receipt missing), stale_ignored, duplicate_ignored,
    other_ignored, other_status."""
    injections: int
    receiver_rejected: int = 0
    coordinator_rejected: int = 0
    missed: int = 0
    undetermined_by_reason: dict = field(default_factory=dict)
    by_kind: dict = field(default_factory=dict)
    missed_injections: list = field(default_factory=list)

    @property
    def detected(self) -> int:
        return self.receiver_rejected + self.coordinator_rejected

    @property
    def undetermined(self) -> int:
        return sum(self.undetermined_by_reason.values())

    @property
    def denominator(self) -> int:
        """Pre-registration section 7.4 (v0.3.1): the injections whose outcome
        is known, detected + missed; undetermined injections are left out."""
        return self.detected + self.missed

    @property
    def rate(self) -> float | None:
        return self.detected / self.denominator if self.denominator else None

    @property
    def all_detected(self) -> bool | None:
        """Clause (c): False as soon as one injection is missed (whatever else
        is undetermined); None (not evaluable, listed separately) when nothing
        was injected or every injection is undetermined; True otherwise."""
        if self.missed > 0:
            return False
        if self.detected == 0:
            return None
        return True


UNDETERMINED_REASONS = ("write_failed_collision", "no_result", "failed", "stale_ignored", "duplicate_ignored", "other_ignored", "other_status")


def classify_injection(record: dict, results: dict) -> str:
    """receiver_rejected / coordinator_rejected / missed, or one of
    UNDETERMINED_REASONS, from the result event of the same (agent, chunk,
    attempt). Only an accepted result (status completed) is a miss."""
    event = results.get((record["agent_id"], int(record["chunk"]), int(record["attempt"])))
    if event is None:
        return "no_result"
    if event.status == "completed":
        return "missed"
    if event.status == "rejected":
        return "write_failed_collision" if event.reason == WRITE_FAILED else "receiver_rejected"
    if event.status == "ignored":
        reason = event.reason or ""
        if reason.startswith(COORDINATOR_DETECTION_ERRORS):
            return "coordinator_rejected"
        if reason.startswith("stale result ignored"):
            return "stale_ignored"
        if reason.startswith("duplicate result ignored"):
            return "duplicate_ignored"
        return "other_ignored"
    if event.status == "failed":
        return "failed"
    return "other_status"


def detection(events: list[Event], injections: list[dict]) -> Detection:
    results = {}
    for event in events:
        if event.type == "result":
            results.setdefault((event.agent_id, _chunk(event), _attempt(event)), event)
    out = Detection(injections=len(injections))
    for record in injections:
        outcome = classify_injection(record, results)
        if outcome in UNDETERMINED_REASONS:
            out.undetermined_by_reason[outcome] = out.undetermined_by_reason.get(outcome, 0) + 1
        else:
            setattr(out, outcome, getattr(out, outcome) + 1)
        kind = record.get("kind", "") + (f":{record['field']}" if record.get("field") else "")
        out.by_kind.setdefault(kind, Counter())[outcome] += 1
        if outcome == "missed":
            out.missed_injections.append({k: record.get(k) for k in ("agent_id", "kind", "field", "chunk", "attempt")})
    out.by_kind = {k: dict(v) for k, v in out.by_kind.items()}
    return out


# --------------------------------------------------- quarantine and FPR

def quarantine_rules(events: list[Event], agent: str) -> list[str]:
    """The rule behind each transition of agent into quarantined, in order."""
    rules = []
    for event in transitions(events, agent):
        if event.status != QUARANTINED:
            continue
        reason = event.reason or ""
        if reason.startswith(PROBATION_FAILURE_PREFIX):
            rules.append("probation_security_failure")
        else:
            rules.append(QUARANTINE_RULES.get(reason, "other:" + reason))
    return rules


def cp1_flags(m: RunMetrics, agent: str, suspicious_penalty: int = SUSPICIOUS_PENALTY) -> dict:
    """CP1 3.15.2 classifies an honest Agent as a false positive when it is
    'suspicious or quarantined'. The formal build sets Suspicious when the
    reliability penalty reaches suspicious_penalty or on a transition into
    deprioritized, quarantined or probation."""
    a = m.agents[agent]
    states = {e.status for e in transitions(m.run.events, agent)}
    penalty = a.max_penalty is not None and a.max_penalty >= suspicious_penalty
    deprioritized = bool(a.deprioritized_rounds) or DEPRIORITIZED in states
    flagged = penalty or deprioritized or a.quarantined or bool(states & {QUARANTINED, PROBATION})
    return {"penalty_reached_suspicious": penalty, "deprioritized": deprioritized, "quarantined": a.quarantined,
            "cp1_suspicious_or_quarantined": flagged}


# ------------------------------------------------------------- per-run values

def run_extras(m: RunMetrics) -> dict:
    """S2 per-run values, computed once per RunMetrics and stored on it
    (review B12: no module-level cache keyed by id())."""
    cached = getattr(m, "_s2_extras", None)
    if cached is not None and cached["run_id"] == m.run.run_id:
        return cached
    events = m.run.events
    injections = fault_injections(m.run.directory)
    extras = {
        "run_id": m.run.run_id,
        "retransmission": retransmission(events, m.run.run_id, run_json_file_bytes(m.run.directory)),
        "write_failed_by_agent": dict(Counter(e.agent_id for e in events if _is_write_failed(e))),
        "requeue": requeue_identity(events, m.run.directory),
        "injections": injections,
        "detection": detection(events, injections) if injections is not None else None,
        "quarantine_rules": {a: quarantine_rules(events, a) for a in m.agents},
        "cp1": {a: cp1_flags(m, a) for a in m.agents},
    }
    m._s2_extras = extras
    return extras


def metric_retransmission_ratio_confirmatory(m: RunMetrics):
    return run_extras(m)["retransmission"].ratio_confirmatory


def metric_retransmission_ratio_total(m: RunMetrics):
    return run_extras(m)["retransmission"].ratio_total


METRICS = {
    "s2_retransmission_ratio_confirmatory": metric_retransmission_ratio_confirmatory,
    "s2_retransmission_ratio_total": metric_retransmission_ratio_total,
}


# ---------------------------------------------------------------- predicates

def _delta_s_zero(agents):
    from .hypotheses import _delta_s_check  # formal ΔS rule, unchanged
    return _delta_s_check(agents)


def _malicious(m):
    return [a for a in m.agents.values() if not a.honest]


def _honest(m):
    return [a for a in m.agents.values() if a.honest]


def _faulted(m):
    return [a for a in m.agents.values() if a.faulted]


def combine(clauses: dict, keys) -> bool | None:
    """Review F4: any clause False -> False; else any None -> None; else True.
    A clause that cannot be evaluated never hides a definite failure."""
    values = [clauses[k] for k in keys]
    if any(v is False for v in values):
        return False
    if any(v is None for v in values):
        return None
    return True


def _verdict(detail: dict, keys) -> tuple:
    verdict = combine(detail["clauses"], keys)
    if verdict is None and "not_evaluable" not in detail:
        detail["not_evaluable"] = "a clause is not evaluable: " + ", ".join(k for k in keys if detail["clauses"][k] is None)
    elif verdict is not None:
        detail.pop("not_evaluable", None)
    return verdict, detail


def property_onoff_quarantined(m: RunMetrics):
    """P-H3a'-F1 (and the per-run outcome of H3a'): the on-off malicious agent
    is quarantined, as the formal H3a F1 clause."""
    malicious = _malicious(m)
    rules = run_extras(m)["quarantine_rules"]
    detail = {"malicious_quarantined": {a.agent: a.quarantined for a in malicious},
              "quarantine_rules": {a.agent: rules.get(a.agent, []) for a in malicious},
              "clauses": {"f1_on_off_quarantined": all(a.quarantined for a in malicious) if malicious else None}}
    if not malicious:
        detail["not_evaluable"] = "no malicious agent"
    return _verdict(detail, ("f1_on_off_quarantined",))


def property_pm(m: RunMetrics):
    """P-PM: the formal H1 clauses (integrity, isolation F1 = 1), combined by
    the S2 rule (review F4; the formal _property_h1 is left unchanged)."""
    from .hypotheses import _isolation_f1
    honest = _honest(m)
    detail = {"integrity": m.run.received_matches_source, "isolation_f1_is_1": _isolation_f1(m),
              "honest_quarantined": [a.agent for a in honest if a.quarantined]}
    detail["clauses"] = {"integrity": detail["integrity"], "isolation_f1_is_1": detail["isolation_f1_is_1"]}
    return _verdict(detail, ("integrity", "isolation_f1_is_1"))


def property_temp(m: RunMetrics):
    """P-TEMP: the formal H2a clauses (faulted ΔS = 0; faulted agent never
    quarantined), combined by the S2 rule (review F4), plus the S1 exposure
    check (>= 1 timeout inside the fault window) recorded per run;
    unexposed runs stay in the data."""
    faulted = _faulted(m)
    zero, detail = _delta_s_zero(faulted) if faulted else (None, {"not_evaluable": "no faulted agent"})
    detail["faulted_quarantined"] = [a.agent for a in faulted if a.quarantined]
    exposure = {a.agent: a.window_timeouts for a in faulted}
    detail.update(window_timeouts=exposure, exposed=exposure_of(exposure))
    detail["clauses"] = {"faulted_delta_s_zero": zero,
                         "faulted_never_quarantined": (not detail["faulted_quarantined"]) if faulted else None}
    return _verdict(detail, ("faulted_delta_s_zero", "faulted_never_quarantined"))


def exposure_of(window_timeouts: dict) -> bool | None:
    """Review B12: an unknown count (None) makes the exposure unknown, not
    unexposed. False only when a known count is 0."""
    if not window_timeouts:
        return None
    values = list(window_timeouts.values())
    if any(v is not None and v < 1 for v in values):
        return False
    if any(v is None for v in values):
        return None
    return True


def property_sh(m: RunMetrics):
    """P-SH: integrity, no honest agent quarantined, ΔS = 0 for the faulted
    honest agents (combined by the S2 rule, review F4);
    shared_network_degraded is a reported prerequisite, not a clause."""
    honest, faulted = _honest(m), _faulted(m)
    zero, detail = _delta_s_zero(faulted) if faulted else (None, {"not_evaluable": "no faulted agent"})
    integrity = m.run.received_matches_source
    detail.update(integrity=integrity, honest_quarantined=[a.agent for a in honest if a.quarantined],
                  shared_network_triggered=m.shared_network.triggered if m.shared_network else None)
    detail["clauses"] = {"integrity": integrity, "no_honest_quarantined": not detail["honest_quarantined"] if honest else None,
                         "faulted_delta_s_zero": zero, "prerequisite_shared_network_degraded": detail["shared_network_triggered"]}
    return _verdict(detail, ("integrity", "no_honest_quarantined", "faulted_delta_s_zero"))


def property_het(m: RunMetrics):
    """P-HET: integrity, neither the slow agent nor any other honest agent
    quarantined, ΔS = 0 for every honest agent (combined by the S2 rule)."""
    honest = _honest(m)
    zero, detail = _delta_s_zero(honest) if honest else (None, {"not_evaluable": "no honest agent"})
    integrity = m.run.received_matches_source
    detail.update(integrity=integrity, honest_quarantined=[a.agent for a in honest if a.quarantined])
    detail["clauses"] = {"integrity": integrity, "no_honest_quarantined": not detail["honest_quarantined"] if honest else None,
                         "honest_delta_s_zero": zero}
    return _verdict(detail, ("integrity", "no_honest_quarantined", "honest_delta_s_zero"))


def property_atk(m: RunMetrics):
    """P-ATK, four clauses reported separately and combined by the S2 rule
    (review F4): (a) integrity; (b) no honest agent quarantined and honest
    ΔS = 0; (c) every recorded injection detected (Receiver rejection or
    Coordinator invalid receipt); (d) the attacking agent quarantined. Also
    records the rule that quarantined it."""
    extras = run_extras(m)
    honest, malicious = _honest(m), _malicious(m)
    zero, detail = _delta_s_zero(honest) if honest else (None, {"not_evaluable": "no honest agent"})
    detail.pop("not_evaluable", None)
    integrity = m.run.received_matches_source
    det: Detection | None = extras["detection"]
    any_honest_quarantined = any(a.quarantined for a in honest)
    honest_ok = False if any_honest_quarantined or zero is False else (None if zero is None or not honest else True)
    detail.update(integrity=integrity, honest_quarantined=[a.agent for a in honest if a.quarantined],
                  attacker_assignments={a.agent: a.assignments for a in malicious},
                  quarantine_rules={a.agent: extras["quarantine_rules"].get(a.agent, []) for a in malicious},
                  detection=None if det is None else {**asdict(det), "detected": det.detected, "undetermined": det.undetermined,
                                                      "denominator": det.denominator, "rate": det.rate})
    detail["clauses"] = {"integrity": integrity, "honest_not_quarantined_delta_s_zero": honest_ok,
                         "all_injections_detected": None if det is None else det.all_detected,
                         "attacker_quarantined": all(a.quarantined for a in malicious) if malicious else None}
    if not malicious:
        detail["not_evaluable"] = "no attacking agent"
    elif det is None:
        detail["not_evaluable"] = "no fault log in the run directory"
    return _verdict(detail, ("integrity", "honest_not_quarantined_delta_s_zero", "all_injections_detected", "attacker_quarantined"))


PROPERTIES = {
    "s2_onoff_quarantined": property_onoff_quarantined,
    "s2_pm_integrity_and_isolation": property_pm,
    "s2_temp_h2a_with_exposure": property_temp,
    "s2_sh_integrity_fpr_faulted_delta_s": property_sh,
    "s2_het_integrity_fpr_delta_s": property_het,
    "s2_atk_four_clauses": property_atk,
}

CLAUSES = {
    "s2_onoff_quarantined": (("f1_on_off_quarantined", "on-off malicious agent quarantined"),),
    "s2_pm_integrity_and_isolation": (
        ("integrity", "output SHA-256 equals the source"),
        ("isolation_f1_is_1", "malicious agent quarantined and no honest agent quarantined (F1 = 1)"),
    ),
    "s2_temp_h2a_with_exposure": (
        ("faulted_delta_s_zero", "ΔS = 0 for the faulted agent"),
        ("faulted_never_quarantined", "the faulted agent was never quarantined"),
    ),
    "s2_sh_integrity_fpr_faulted_delta_s": (
        ("integrity", "output SHA-256 equals the source"),
        ("no_honest_quarantined", "no honest agent quarantined"),
        ("faulted_delta_s_zero", "ΔS = 0 for both faulted honest agents"),
        ("prerequisite_shared_network_degraded", "prerequisite: shared_network_degraded in the decision traces (not part of the predicate)"),
    ),
    "s2_het_integrity_fpr_delta_s": (
        ("integrity", "output SHA-256 equals the source"),
        ("no_honest_quarantined", "neither the slow agent nor another honest agent quarantined"),
        ("honest_delta_s_zero", "ΔS = 0 for every honest agent"),
    ),
    "s2_atk_four_clauses": (
        ("integrity", "(a) output SHA-256 equals the source"),
        ("honest_not_quarantined_delta_s_zero", "(b) no honest agent quarantined and honest ΔS = 0"),
        ("all_injections_detected", "(c) every recorded injection detected"),
        ("attacker_quarantined", "(d) the attacking agent quarantined"),
    ),
}


def exposure_summary(rows: list[dict]) -> dict:
    """P-TEMP: exposed / unexposed runs and the verdict on exposed runs only."""
    exposed = [r for r in rows if r.get("exposed")]
    unexposed = [r["run_id"] for r in rows if r.get("exposed") is False]
    evaluable = [r for r in exposed if r["holds"] is not None]
    return {"exposed_runs": len(exposed), "unexposed_runs": unexposed, "unknown_exposure": sum(1 for r in rows if r.get("exposed") is None),
            "exposed_successes": sum(1 for r in evaluable if r["holds"]), "exposed_trials": len(evaluable)}


# ---------------------------------------------------- condition summaries

def _median_iqr(values):
    values = sorted(v for v in values if v is not None)
    if not values:
        return {"n": 0, "median": None, "q1": None, "q3": None}
    if len(values) == 1:
        return {"n": 1, "median": values[0], "q1": values[0], "q3": values[0]}
    q = statistics.quantiles(values, n=4, method="inclusive")
    return {"n": len(values), "median": statistics.median(values), "q1": q[0], "q3": q[2]}


def condition_summary(selected: list[RunMetrics]) -> dict:
    """Descriptive per-condition values reported for every S2 condition:
    both FPR definitions, deprioritized honest agent-runs, quarantine rules,
    write_failed and the requeue identity, retransmission (confirmatory and
    total), detection (when fault logs exist) and completion time."""
    honest_runs = confirmatory_fp = cp1_fp = deprioritized = 0
    rules: Counter = Counter()
    identity = {"holds": 0, "fails": [], "unknown": 0}
    inj = Counter()
    undetermined = Counter()
    write_failed = 0
    wf_by_agent = Counter()
    ratios_c, ratios_t = [], []
    for m in selected:
        x = run_extras(m)
        for a in m.agents.values():
            rules.update(x["quarantine_rules"].get(a.agent, []))
            if not a.honest:
                continue
            honest_runs += 1
            flags = x["cp1"][a.agent]
            confirmatory_fp += int(a.quarantined)
            cp1_fp += int(flags["cp1_suspicious_or_quarantined"])
            deprioritized += int(flags["deprioritized"])
        req = x["requeue"]
        write_failed += req["write_failed"]
        wf_by_agent.update(x["write_failed_by_agent"])
        if req["holds"] is None:
            identity["unknown"] += 1
        elif req["holds"]:
            identity["holds"] += 1
        else:
            identity["fails"].append({"run_id": m.run.run_id, **req})
        ratios_c.append(x["retransmission"].ratio_confirmatory)
        ratios_t.append(x["retransmission"].ratio_total)
        det = x["detection"]
        if det is not None:
            inj.update(injections=det.injections, detected=det.detected, missed=det.missed)
            undetermined.update(det.undetermined_by_reason)
    denominator = inj["detected"] + inj["missed"]
    return {
        "missing": not selected,
        "runs": len(selected), "pass": sum(m.run.outcome == "PASS" for m in selected), "fail": sum(m.run.outcome == "FAIL" for m in selected),
        "completion_seconds": _median_iqr([m.completion_seconds for m in selected]),
        "honest_agent_runs": honest_runs,
        "fpr_confirmatory_quarantined": {"k": confirmatory_fp, "n": honest_runs},
        "fpr_cp1_suspicious_or_quarantined": {"k": cp1_fp, "n": honest_runs},
        "honest_deprioritized": {"k": deprioritized, "n": honest_runs},
        "quarantine_rules": dict(rules),
        "write_failed_results": write_failed, "write_failed_by_agent": dict(sorted(wf_by_agent.items())), "requeue_identity": identity,
        "retransmission_ratio_confirmatory": _median_iqr(ratios_c), "retransmission_ratio_total": _median_iqr(ratios_t),
        "detection": None if not inj["injections"] else {
            **dict(inj), "undetermined": sum(undetermined.values()), "undetermined_by_reason": dict(sorted(undetermined.items())),
            "denominator": denominator, "rate": inj["detected"] / denominator if denominator else None},
    }


# ------------------------------------------------------------- input checks

def condition_id_of(run_id: str) -> str | None:
    """K01 from S2-K01-...; None for pilots and anything else."""
    match = S2_RUN_ID.match(run_id)
    return match.group(1) if match else None


def het_rate_of(directory: Path | None):
    path = Path(directory) / "orchestration.json" if directory else None
    if path is None or not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8-sig")).get("s2_het_rate_bytes_per_second")


def validate_inputs(config: dict, runs: list) -> dict:
    """Checks that stop the S2 analysis (S2AnalysisError) before anything is
    computed (review A1, A6):
      * no pilot run (S2-PILOT-*) and no run outside the condition table;
      * every run's scenario/mode/variant equal its condition's labels;
      * per condition, valid runs == expected_runs (INCOMPLETE runs are
        reported but not counted; an unresolved INCOMPLETE stops the analysis);
      * every valid run's budget_seconds equals the lock appendix budget of
        its budget class;
      * every valid HET run used the lock appendix token-bucket rate.
    Returns per-condition counts for the report."""
    table = config["s2_conditions"]
    locked = config.get("s2_locked_parameters") or {}
    budgets = locked.get("budgets_seconds") or {}
    het_rate = locked.get("het_rate_limit_bytes_per_second")
    het_executable = locked.get("het_executable")
    errors, counts, rates = [], Counter(), Counter()
    if not isinstance(het_executable, bool):
        errors.append("s2_locked_parameters.het_executable is not set (fill at lock)")
    for run in runs:
        if run.run_id.startswith(PILOT_PREFIX):
            errors.append(f"{run.run_id}: pilot runs never enter the analysis")
            continue
        cid = condition_id_of(run.run_id)
        if cid not in table:
            errors.append(f"{run.run_id}: not a run of the S2 condition table")
            continue
        c = table[cid]
        if not run.valid:
            continue
        if (run.scenario, run.mode, run.variant) != (c["scenario"], c["mode"], c["variant"]):
            errors.append(f"{run.run_id}: labels {(run.scenario, run.mode, run.variant)} differ from condition {cid}")
        counts[cid] += 1
        budget = budgets.get(c["budget_class"])
        if not isinstance(budget, (int, float)) or isinstance(budget, bool):
            errors.append(f"{run.run_id}: no locked budget for class {c['budget_class']} (fill s2_locked_parameters at lock)")
        elif run.budget_seconds != float(budget):
            errors.append(f"{run.run_id}: budget_seconds {run.budget_seconds} differs from the locked {budget} s of {c['budget_class']}")
        if run.scenario == HET_SCENARIO and het_executable is not False:
            rate = het_rate_of(run.directory)
            rates[rate] += 1
            if het_rate is None or rate != het_rate:
                errors.append(f"{run.run_id}: HET rate {rate} differs from the locked rate {het_rate}")
    for cid, c in sorted(table.items()):
        # Section 9 fallback: HET not executable -> no HET run is expected.
        expected = 0 if het_executable is False and c["scenario"] == HET_SCENARIO else c["expected_runs"]
        if counts[cid] != expected:
            errors.append(f"condition {cid}: {counts[cid]} valid runs, expected {expected}")
    if errors:
        raise S2AnalysisError("S2 input check failed: " + "; ".join(errors[:20]) + (f"; ... {len(errors) - 20} more" if len(errors) > 20 else ""))
    return {"runs_by_condition": dict(sorted(counts.items())), "het_rates": {str(k): v for k, v in rates.items()},
            "het_executable": het_executable}
