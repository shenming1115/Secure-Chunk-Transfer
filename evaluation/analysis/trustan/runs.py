"""Run discovery, metadata and outcome classification.

Input contract (one directory per run):

  events.jsonl   coordinator -event-log output (required)
  run.json       metadata written by the Linux orchestration, including its
                 own outcome field PASS / FAIL / INCOMPLETE, see README

Formal data: the outcome is read from run.json as is; the pipeline never
reclassifies it. A run directory without run.json is INCOMPLETE.

Historical stage5 data only (historical=True, CLI --stage5-historical): the
stage5 adapter reads the files written by scripts/run-stage5-live-windows.ps1
(experiment-profile.json, result.json, ground-truth.json, fault-schedule.json)
and maps its MANUAL_CHECK result to INCOMPLETE.

Formal data must also record budget_seconds (else INCOMPLETE) and startup "gate" (2026-10-08): stream
pre-created, every agent alive and logged its readiness line, then the
coordinator. Any other or missing startup value makes the run INCOMPLETE
(test-harness failure). Historical stage5 data has no startup field and is
exempt.

Outcomes: PASS and FAIL are valid data. INCOMPLETE (evidence write failure,
teardown failure, test-harness failure) is excluded from every metric and
test but counted and reported with its reason.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from .events import Event, EvidenceError, load_events, parse_time

PASS, FAIL, INCOMPLETE = "PASS", "FAIL", "INCOMPLETE"
REQUIRED_STARTUP = "gate"
VALID_OUTCOMES = (PASS, FAIL)
EVIDENCE_ERROR_PREFIX = "evidence_error:"
BUDGET_MISMATCH = EVIDENCE_ERROR_PREFIX + "budget_mismatch"
S2_RUN_ID = re.compile(r"^S2-([A-Z]\d{2})-")  # S2-PILOT-... never matches


class DuplicateRunIdError(ValueError):
    """Two run directories carry the same run_id (e.g. one batch unpacked
    twice); the analysis refuses to run rather than count a run twice."""

HONEST_LABELS = {"honest", "slow_honest", "intermittently_unavailable"}
MALICIOUS_LABELS = {"persistently_malicious", "on_off_malicious"}

# The fixed-threshold mode is configured through this file by
# scripts/run-formal-matrix.ps1; it is the mode's own configuration, not an
# ablation of it.
MODE_DEFAULT_CONFIGS = {"verification-driven-fixed": "ablation.fixed-threshold.json"}


# Scenario names are compared after this mapping. The fault campaign and the
# stage5 harness (docs/fault-campaign-method-20260923.md,
# scripts/fault-schedule.ps1) use the names on the left; the pre-registration
# uses those on the right. Each pair names one and the same scenario.
SCENARIO_ALIASES = {
    "temporary-timeout-recovery": "temporary-timeout-and-recovery",
    "shared-network-malicious-control": "shared-network-fault-with-malicious-control",
}


def normalize_scenario(name: str) -> str:
    name = (name or "").strip()
    return SCENARIO_ALIASES.get(name, name)


def normalize_label(label: str) -> str:
    """Agent flags use hyphens (persistently-malicious), stage5
    ground-truth.json uses underscores; compare in underscore form."""
    return (label or "").strip().lower().replace("-", "_")


@dataclass
class Fault:
    affected_agents: list[str]
    start: datetime
    end: datetime


@dataclass
class Run:
    run_id: str
    directory: Path
    outcome: str
    incomplete_reason: str = ""
    mode: str = ""
    scenario: str = ""
    variant: str = "full"
    repetition: int | None = None
    seed: int | None = None
    ground_truth: dict[str, str] = field(default_factory=dict)
    fault: Fault | None = None
    budget_seconds: float | None = None  # harness time budget of the run
    # FAIL sub-reason written by the orchestration (e.g. budget_exceeded,
    # coordinator_invariant_late_redelivery); empty for PASS.
    failure_reason: str = ""
    received_matches_source: bool | None = None  # SHA-256 of output vs input
    events: list[Event] | None = None
    source: str = ""

    @property
    def valid(self) -> bool:
        return self.outcome in VALID_OUTCOMES

    def honest_agents(self) -> list[str]:
        return sorted(a for a, label in self.ground_truth.items() if label in HONEST_LABELS)

    def malicious_agents(self) -> list[str]:
        return sorted(a for a, label in self.ground_truth.items() if label in MALICIOUS_LABELS)

    def faulted_honest_agents(self) -> list[str]:
        """Honest agents targeted by the bounded fault; without a fault
        schedule, honest agents whose label is not plain 'honest'."""
        honest = set(self.honest_agents())
        if self.fault:
            return sorted(a for a in self.fault.affected_agents if a in honest)
        return sorted(a for a in honest if self.ground_truth.get(a) != "honest")

    def condition(self) -> dict:
        return {"mode": self.mode, "scenario": self.scenario, "variant": self.variant}

    @property
    def condition_id(self) -> str | None:
        """S2 run IDs only (S2-<condition>-...): the condition, e.g. K01;
        None for pilots (S2-PILOT-...) and every other run."""
        match = S2_RUN_ID.match(self.run_id)
        return match.group(1) if match else None


def _read_json(path: Path):
    with path.open("r", encoding="utf-8-sig") as handle:
        return json.load(handle)


def variant_from_config(mode: str, scheduler_config: str) -> str:
    name = Path((scheduler_config or "").replace("\\", "/")).name
    if not name or name == MODE_DEFAULT_CONFIGS.get(mode):
        return "full"
    if name.startswith("ablation.") and name.endswith(".json"):
        return name[len("ablation."):-len(".json")]
    return "full" if name.startswith("scheduler.") else name


def _fault_from_stage5(data: dict) -> Fault | None:
    definition = data.get("definition") or data
    start = parse_time(data.get("actual_start_utc"))
    duration = definition.get("duration_ms")
    if start is None or duration is None:
        return None
    return Fault(affected_agents=list(definition.get("affected_agents") or []), start=start, end=start + timedelta(milliseconds=float(duration)))


def _fault_from_run_json(data: dict | None) -> Fault | None:
    if not data:
        return None
    start, end = parse_time(data.get("start_utc")), parse_time(data.get("end_utc"))
    if start is None or end is None:
        raise ValueError("fault requires start_utc and end_utc")
    return Fault(affected_agents=list(data.get("affected_agents") or []), start=start, end=end)


def load_run(directory: str | Path, historical: bool = False, formal_budget_seconds: float | None = None) -> Run:
    """historical=True enables the stage5 adapter for directories without
    run.json; formal data must carry run.json.

    formal_budget_seconds (formal data only, ignored with historical=True):
    run.json budget_seconds must equal it, else the run is INCOMPLETE with
    reason evidence_error:budget_mismatch."""
    directory = Path(directory)
    run_json = directory / "run.json"
    if run_json.is_file():
        run = _load_run_json(directory, run_json, None if historical else formal_budget_seconds)
    elif historical:
        run = _load_stage5(directory)
    else:
        return Run(run_id=directory.name, directory=directory, outcome=INCOMPLETE,
                   incomplete_reason="harness_failure: run.json missing (formal data carries its outcome there; "
                                     "use --stage5-historical for stage5 data)", source="none")
    # Evidence is read for every non-INCOMPLETE run; an unreadable events
    # file turns the run into INCOMPLETE (evidence write failure).
    if run.outcome != INCOMPLETE:
        try:
            run.events = load_events(directory / "events.jsonl")
        except EvidenceError as exc:
            run.outcome, run.incomplete_reason = INCOMPLETE, f"evidence_write_failure: {exc}"
    if run.outcome == PASS and run.events is not None and not any(e.type == "final" and e.status == "verified" for e in run.events):
        # The orchestration says PASS but the coordinator evidence never
        # verified the transfer: the evidence contradicts the outcome. The run
        # is excluded (no completion time exists) and reported with its
        # reason, never silently dropped.
        run.outcome = INCOMPLETE
        run.incomplete_reason = EVIDENCE_ERROR_PREFIX + " PASS run without a verified final event in events.jsonl"
    if run.valid and not run.ground_truth and run.events:
        run.ground_truth = _ground_truth_from_events(run.events)
    return run


def _load_run_json(directory: Path, path: Path, formal_budget_seconds: float | None = None) -> Run:
    data = _read_json(path)
    outcome = str(data.get("outcome", "")).upper()
    if outcome not in (PASS, FAIL, INCOMPLETE):
        return Run(run_id=data.get("run_id") or directory.name, directory=directory, outcome=INCOMPLETE, incomplete_reason=f"harness_failure: invalid outcome {data.get('outcome')!r}", source="run.json")
    reason = str(data.get("incomplete_reason") or "")
    startup = data.get("startup")
    if outcome != INCOMPLETE and startup != REQUIRED_STARTUP:
        outcome = INCOMPLETE
        reason = f"harness_failure: startup {startup!r} is not the required {REQUIRED_STARTUP!r} (gated start-up)"
    elif outcome != INCOMPLETE and formal_budget_seconds is not None and _number(data.get("budget_seconds")) != float(formal_budget_seconds):
        # Formal data: every run has the pre-registered budget
        # (hypotheses.json formal_budget_seconds); a different or missing
        # value is an orchestration problem.
        outcome = INCOMPLETE
        reason = (f"{BUDGET_MISMATCH}: budget_seconds={data.get('budget_seconds')!r}, "
                  f"expected formal_budget_seconds={formal_budget_seconds!r} (orchestration problem)")
    elif outcome != INCOMPLETE and _number(data.get("budget_seconds")) is None:
        # The run budget belongs to the orchestration; the 120 s default is
        # for historical stage5 smoke data only.
        outcome = INCOMPLETE
        reason = "harness_failure: budget_seconds missing (run.json must record the run budget)"
    return Run(
        run_id=str(data.get("run_id") or directory.name), directory=directory, outcome=outcome,
        incomplete_reason=reason, mode=str(data.get("mode") or ""),
        scenario=normalize_scenario(str(data.get("scenario") or "")), variant=str(data.get("variant") or "full"),
        repetition=data.get("repetition"), seed=data.get("seed"),
        budget_seconds=_number(data.get("budget_seconds")),
        failure_reason=str(data.get("failure_reason") or "") if outcome == FAIL else "",
        received_matches_source=data.get("received_matches_source") if isinstance(data.get("received_matches_source"), bool) else None,
        ground_truth={a: normalize_label(l) for a, l in (data.get("ground_truth") or {}).items()},
        fault=_fault_from_run_json(data.get("fault")), source="run.json",
    )


def _load_stage5(directory: Path) -> Run:
    run = Run(run_id=directory.name, directory=directory, outcome=INCOMPLETE, source="stage5")
    try:
        result = _read_json(directory / "result.json")
    except (OSError, ValueError) as exc:
        run.incomplete_reason = f"evidence_write_failure: result.json ({exc.__class__.__name__})"
        return run
    try:
        profile = _read_json(directory / "experiment-profile.json")
    except (OSError, ValueError):
        profile = {}
    run.mode = str(profile.get("scheduling_mode") or profile.get("mode") or result.get("mode") or "")
    run.scenario = normalize_scenario(str(profile.get("scenario") or result.get("scenario") or ""))
    run.budget_seconds = _number(profile.get("timeout_seconds"))
    run.variant = variant_from_config(run.mode, str(profile.get("scheduler_config") or ""))
    run.repetition = result.get("run_index")
    run.seed = profile.get("random_seed")
    run.run_id = str(profile.get("experiment_id") or directory.name)
    truth = profile.get("agent_ground_truth")
    if not truth and (directory / "ground-truth.json").is_file():
        truth = _read_json(directory / "ground-truth.json")
    run.ground_truth = {a: normalize_label(l) for a, l in (truth or {}).items()}
    if (directory / "fault-schedule.json").is_file():
        run.fault = _fault_from_stage5(_read_json(directory / "fault-schedule.json"))
    label = str(result.get("result") or "").upper()
    if label in (PASS, FAIL):
        run.outcome = label
    else:
        # MANUAL_CHECK: the stage5 launcher could not classify its evidence.
        run.incomplete_reason = f"harness_unclassified: stage5 result {label or 'missing'}"
    return run


def _number(value) -> float | None:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _ground_truth_from_events(events: list[Event]) -> dict[str, str]:
    """Fallback: result events carry the Agent's heartbeat ground_truth."""
    truth: dict[str, str] = {}
    for event in events:
        label = event.raw.get("ground_truth")
        if event.type == "result" and event.agent_id and label:
            truth.setdefault(event.agent_id, normalize_label(label))
    return truth


def discover_runs(root: str | Path, historical: bool = False, formal_budget_seconds: float | None = None) -> list[Run]:
    """Every directory below root containing events.jsonl or run.json (and,
    for historical stage5 data, result.json) is one run.

    Raises DuplicateRunIdError when two directories carry the same run_id
    (the same data unpacked twice, a copied run): both paths are named."""
    root = Path(root)
    found = set()
    markers = ("events.jsonl", "run.json", "result.json") if historical else ("events.jsonl", "run.json")
    for marker in markers:
        for path in root.rglob(marker):
            found.add(path.parent)
    runs = [load_run(directory, historical=historical, formal_budget_seconds=formal_budget_seconds) for directory in sorted(found)]
    seen: dict[str, Path] = {}
    duplicates = []
    for run in runs:
        if run.run_id in seen:
            duplicates.append(f"run_id {run.run_id!r}: {seen[run.run_id]} and {run.directory}")
        else:
            seen[run.run_id] = run.directory
    if duplicates:
        raise DuplicateRunIdError("duplicate run_id in " + str(root) + ": " + "; ".join(duplicates))
    return runs
