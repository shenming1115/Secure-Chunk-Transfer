"""Synthetic coordinator events with the stage0 field layout."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

T0 = datetime(2026, 9, 23, 12, 0, 0, tzinfo=timezone.utc)


def ts(seconds: float) -> str:
    """Go-style RFC 3339 with nanoseconds."""
    when = T0 + timedelta(seconds=seconds)
    return when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond:06d}123Z"


def event(kind: str, t: float, agent: str = "", status: str = "", reason: str = "", metrics: dict | None = None, **extra) -> dict:
    data = {"timestamp": ts(t), "type": kind}
    if agent:
        data["agent_id"] = agent
    if status:
        data["status"] = status
    if reason:
        data["reason"] = reason
    if metrics is not None:
        data["metrics"] = metrics
    data.update(extra)
    return data


def start(t: float = 0.0) -> dict:
    return event("session_lifecycle", t, status="active", reason="coordinator_started", metrics={"resume": False})


def final(t: float) -> dict:
    return event("final", t, status="verified", metrics={"blake3": "0" * 64})


def assignment(t: float, agent: str, candidates: list[tuple], penalty: int = 0, **extra) -> dict:
    """candidates: (agent_id, S, O[, state]); extra: e.g. chunk_index, attempt"""
    records = []
    for c in candidates:
        state = c[3] if len(c) > 3 else "healthy"
        records.append({"agent_id": c[0], "eligible": True, "state": state, "security_trust": c[1], "operational_reliability": c[2]})
    return event("assignment", t, agent=agent, reason="healthy_registered",
                 metrics={"decision": {"agent_id": agent, "penalty": penalty}, "causal_trace": {"candidates": records, "selected_agent": agent}}, **extra)


def transition(t: float, agent: str, frm: str, to: str, s: float = 1.0, o: float = 1.0) -> dict:
    return event("agent_state_transition", t, agent=agent, status=to, reason="test",
                 metrics={"from": frm, "to": to, "security_trust": s, "operational_reliability": o})


def result(t: float, agent: str, status: str = "completed", reason: str = "", ground_truth: str = "", **extra) -> dict:
    if ground_truth:
        extra["ground_truth"] = ground_truth
    return event("result", t, agent=agent, status=status, reason=reason, **extra)


def timeout(t: float, agent: str, **extra) -> dict:
    return event("timeout", t, agent=agent, status="requeued", reason="lease_timeout", **extra)


def quarantine(t: float, agent: str, penalty: int) -> dict:
    return event("quarantine", t, agent=agent, status="quarantined", metrics={"penalty": penalty})


def write_run(directory: Path, events: list[dict], *, outcome="PASS", mode="dual-trust-adaptive", scenario="normal",
              variant="full", ground_truth=None, fault=None, repetition=1, run_id=None, reason="", budget=120, startup="gate", **meta_extra) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / "events.jsonl").open("w", encoding="utf-8") as handle:
        for item in events:
            handle.write(json.dumps(item) + "\n")
    meta = {"run_id": run_id or directory.name, "outcome": outcome, "mode": mode, "scenario": scenario, "variant": variant,
            "repetition": repetition, "ground_truth": ground_truth or {}}
    if reason:
        meta["incomplete_reason"] = reason
    if budget is not None:
        meta["budget_seconds"] = budget
    if startup is not None:
        meta["startup"] = startup
    meta.update(meta_extra)
    if fault:
        meta["fault"] = {"affected_agents": fault[0], "start_utc": ts(fault[1]), "end_utc": ts(fault[2])}
    (directory / "run.json").write_text(json.dumps(meta), encoding="utf-8")
    return directory
