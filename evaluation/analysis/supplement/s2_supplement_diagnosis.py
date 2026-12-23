#!/usr/bin/env python3
"""Read-only diagnosis of the netem supplement metrics (why X34 rate20 differs):
retransmissions by cause, the malicious agent's timeline, the chunks behind the
"completed by another agent" rate, and where every metric is defined.
DESCRIPTIVE, not pre-registered, no tests; reads events.jsonl, request.json,
run.json and the agent logs of the 20 runs that s2_supplement_analysis.py
selects (same selection, same refusal rule), never writes into them.

Standard library only, `python3 -I -X utf8 -B`. Frozen code called read-only:
trustan.events.load_events, trustan.s2.retransmission / run_json_file_bytes /
COORDINATOR_DETECTION_ERRORS, and descriptive/s2_descriptive.py
(reassignment_rows, isolation_rows, is_security_failure). The per-chunk
reassignment table repeats reassignment_rows' rule and is checked against it,
as are the retransmitted bytes (against trustan) and the assignments to the
isolated agent (against isolation_rows): any difference stops with exit 4.

What the SUT can do (feature/s2-cp1-completion 48e12c3, read for this script;
code_references.csv in the output lists the lines): a chunk is assigned again
only after (a) a result that retryOrFail requeues (Receiver rejection,
agent-reported failure, invalid receipt, write_failed), (b) a lease timeout
(DueTasks), or (c) a key revocation (RevokeAgent). There is no hedging or
other scheduler-initiated reassignment. The assignment reason is one of
healthy_registered, healthy_registered_avoiding_prior_failure (the chunk has
an avoid list after a failure), fallback_no_healthy_agent. A quarantine expires
after quarantine_seconds (30 s in scheduler.example.json) and the agent enters
probation (probation_assignments 2, one chunk in flight at a time); that
transition happens during agent selection and is not written to events.jsonl,
so probation is read from the assignment's metrics.decision.state.

usage (DC): same inputs as s2_supplement_analysis.py, e.g.
  python3 -I -X utf8 -B s2_supplement_diagnosis.py --supplement-attempts DIR \\
      --formal-attempts DIR --plan plan.csv --supplement-parameters FILE \\
      --config hypotheses-s2.json --out NEW_DIR
exit: 0 written; 2 usage or output exists; 3 input refused; 4 frozen
evidence error or an internal cross-check failed (nothing written).
"""
from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ANALYSIS = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ANALYSIS))
import s2_supplement_analysis as A  # noqa: E402  same selection rule
from trustan.events import EvidenceError, load_events, parse_time  # noqa: E402  frozen, read only
from trustan.s2 import COORDINATOR_DETECTION_ERRORS, S2AnalysisError, retransmission, run_json_file_bytes  # noqa: E402
from descriptive import s2_descriptive as D  # noqa: E402

BANNER = "Read-only descriptive diagnosis of the netem supplement metrics (lock records 13.21-13.23); no tests."
SUT = "feature/s2-cp1-completion 48e12c3911568b7b80271d6cde9f72dd71ba7b86"
MALICIOUS = {"persistently_malicious", "on_off_malicious"}
AGENT_LOG = re.compile(r"agent=(\S+) chunk=(\d+) result=(\S+) receiver=(\S*) reason=(.*?) error=(.*) duration_ms=(-?\d+)\s*$")

# Retransmission causes: the event in events.jsonl that ended the previous attempt.
CAUSES = {
    "receiver_rejected_security": ("result", "status=rejected, reason=<Receiver reason> other than write_failed",
                                   "internal/scheduler/scheduler.go:857 (ResultRejected) -> retryOrFail :1040"),
    "receiver_write_failed": ("result", "status=rejected, reason=write_failed",
                              "internal/scheduler/scheduler.go:857 (RejectWriteFailed branch) -> retryOrFail :1040"),
    "agent_reported_failure": ("result", "status=failed; reason is the Receiver reason (usually empty); the agent's error "
                               "text is only in agent-<id>.log ('error=')", "internal/scheduler/scheduler.go:879 (ResultFailed) -> retryOrFail :1040"),
    "coordinator_invalid_receipt": ("result", "status=ignored, reason starts with a receipt error "
                                    "(trustan.s2.COORDINATOR_DETECTION_ERRORS)", "internal/scheduler/scheduler.go:748 (VerifyReceiptForResult error) -> retryOrFail :1040"),
    "other_result_status": ("result", "any other requeueing status", "internal/scheduler/scheduler.go:748 (default branch) -> retryOrFail :1040"),
    "lease_timeout": ("timeout", "status=requeued, reason=lease_timeout", "internal/scheduler/scheduler.go:710 (DueTasks); event cmd/coordinator/main.go:506"),
    "key_revocation_release": ("agent_revocation_enforced", "agent_id = the previous assignee", "internal/scheduler/scheduler.go:575 (RevokeAgent)"),
    "unexplained": ("", "no requeueing event of the previous attempt found before the new assignment", ""),
}
GO_REFERENCES = [
    ("cmd/coordinator/main.go:963", "assignment event: chunk_index, attempt, agent_id, reason, bytes, metrics.decision (DecisionSnapshot: state, probation_remaining), metrics.causal_trace"),
    ("cmd/coordinator/main.go:595", "result event: status, reason (Receiver reason, or the Coordinator's error when status=ignored)"),
    ("cmd/coordinator/main.go:597-600", "agent_state_transition events: only transitions added while applying a result"),
    ("cmd/coordinator/main.go:603", "quarantine event: metrics.until = end of the quarantine"),
    ("cmd/coordinator/main.go:506", "timeout event (lease_timeout)"),
    ("cmd/agent/main.go:372", "agent log line: agent=, chunk=, result=, receiver=, reason=, error=, duration_ms="),
    ("internal/scheduler/scheduler.go:335-352", "MarkPublishedTo: attempt++ ; attempt >= 2 counts as a retry"),
    ("internal/scheduler/scheduler.go:551,553,567", "assignment reasons: healthy_registered_avoiding_prior_failure, healthy_registered, fallback_no_healthy_agent"),
    ("internal/scheduler/scheduler.go:505", "an agent with probation_remaining > 0 gets at most one chunk in flight"),
    ("internal/scheduler/scheduler.go:575", "RevokeAgent releases active leases (requeue)"),
    ("internal/scheduler/scheduler.go:710", "DueTasks: lease timeout requeue"),
    ("internal/scheduler/scheduler.go:748,857,879", "applyLegacyResult: rejected / failed results"),
    ("internal/scheduler/scheduler.go:1040", "retryOrFail: chunk back to pending (requeue)"),
    ("internal/scheduler/scheduler.go:1197-1209", "refreshQuarantine (called during selection): quarantine expired -> probation, not emitted as an event"),
    ("internal/scheduler/trust.go:225", "security failure during probation -> quarantine again"),
    ("config/scheduler.example.json", "quarantine_seconds 30, probation_assignments 2"),
]


class Inconsistent(Exception):
    """An internal cross-check against the frozen definitions failed."""


def where(rel, needle):
    """'rel:line' of the first line containing needle in analysis/rel."""
    for n, line in enumerate((ANALYSIS / rel).read_text(encoding="utf-8").splitlines(), 1):
        if needle in line:
            return f"analysis/{rel}:{n}"
    return f"analysis/{rel}:?"


def key(e):
    return int(e.raw.get("chunk_index") or 0), int(e.raw.get("attempt") or 0)


def agent_log_errors(d, agent):
    """{(chunk, status): [error, ...]} from agent-<id>.log, in log order."""
    out = {}
    p = d / f"agent-{agent}.log"
    if not p.is_file():
        return out
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        m = AGENT_LOG.search(line)
        if m:
            out.setdefault((int(m.group(2)), m.group(3)), []).append(m.group(6).strip())
    return out


def cause_of(events, pos, chunk, attempt, prev_agent):
    prev = attempt - 1
    for e in reversed(events[:pos]):
        if e.type == "assignment" and key(e) == (chunk, prev):
            break
        if e.type == "timeout" and key(e) == (chunk, prev):
            return "lease_timeout", e
        if e.type == "agent_revocation_enforced" and e.agent_id == prev_agent and prev_agent:
            return "key_revocation_release", e
        if e.type == "result" and key(e) == (chunk, prev):
            if e.status == "rejected":
                return ("receiver_write_failed" if e.reason == "write_failed" else "receiver_rejected_security"), e
            if e.status == "failed":
                return "agent_reported_failure", e
            if e.status == "ignored":
                if (e.reason or "").startswith(COORDINATOR_DETECTION_ERRORS):
                    return "coordinator_invalid_receipt", e
                continue  # stale / duplicate results do not requeue
            if e.status == "completed":
                continue
            return "other_result_status", e
    return "unexplained", None


def reassignment_chunks(events):
    """Per chunk, the rule of descriptive.reassignment_rows (repeated, then cross-checked)."""
    assign, results = {}, {}
    for e in events:
        if e.type == "assignment":
            assign.setdefault(D.key_of(e)[0], []).append(e)
        if e.type in ("result", "timeout"):
            results.setdefault(D.key_of(e), []).append(e)
    rows = []
    for chunk, lst in assign.items():
        lst.sort(key=lambda e: (e.time, D.key_of(e)[1]))
        failures, completions = [], []
        for a in lst:
            for r in results.get((chunk, D.key_of(a)[1]), []):
                cause = None
                if r.type == "timeout":
                    cause = "transport_or_timeout"
                elif D.is_security_failure(r):
                    cause = "security"
                elif r.status == "failed":
                    cause = "transport_or_timeout"
                elif r.status == "rejected" and r.reason == "write_failed":
                    cause = "write_failed"
                elif r.type == "result" and r.status == "completed":
                    completions.append((r.time, r.agent_id or a.agent_id))
                if cause:
                    failures.append((r.time, cause, a.agent_id, r))
        if not failures:
            continue
        failures.sort(key=lambda x: x[0])
        first_time, first_cause = failures[0][0], failures[0][1]
        if not any(a.time > first_time for a in lst):
            continue
        failed_agents = sorted({agent for _, _, agent, _ in failures})
        winner = min(completions)[1] if completions else None
        cls = "never_completed" if winner is None else ("same_agent" if winner in failed_agents else "other_agent")
        rows.append({"chunk": chunk, "first_failure_cause": first_cause, "first_failure_time": first_time,
                     "failures": [(t, c, ag, r) for t, c, ag, r in failures], "failed_agents": failed_agents,
                     "completed_by": winner, "completed_time": min(completions)[0] if completions else None,
                     "class": cls, "in_rate": first_cause in ("security", "transport_or_timeout")})
    return sorted(rows, key=lambda r: r["chunk"])


def diagnose(sel):
    d, req = sel["dir"], sel["request"]
    events = load_events(d / "events.jsonl")
    truth = {spec[0]: spec[1] for spec in req["s2"]["agents"]}
    assignments = [e for e in events if e.type == "assignment"]
    t0 = assignments[0].time if assignments else events[0].time
    rel = lambda t: round((t - t0).total_seconds(), 6) if t is not None else None  # noqa: E731
    logs = {a: agent_log_errors(d, a) for a in truth}
    used = {}
    # 1. every assignment with attempt >= 2, and its cause
    retries, by_cause = [], {}
    for pos, e in enumerate(events):
        if e.type != "assignment":
            continue
        chunk, attempt = key(e)
        decision = e.metrics.get("decision") or {}
        state = decision.get("state") or ""
        if attempt < 2:
            continue
        prev_assign = next((x for x in reversed(events[:pos]) if x.type == "assignment" and key(x) == (chunk, attempt - 1)), None)
        prev_agent = prev_assign.agent_id if prev_assign else ""
        cause, ev = cause_of(events, pos, chunk, attempt, prev_agent)
        err = ""
        if cause == "agent_reported_failure" and ev is not None:
            k = (chunk, "failed")
            n = used.get((ev.agent_id, k), 0)
            errs = logs.get(ev.agent_id, {}).get(k, [])
            err = errs[n] if n < len(errs) else "(no matching agent log line)"
            used[(ev.agent_id, k)] = n + 1
        row = {"run_id": sel["run_id"], "condition_id": sel["condition_id"], "chunk": chunk, "attempt": attempt,
               "t_rel_s": rel(e.time), "agent": e.agent_id, "agent_truth": truth.get(e.agent_id, ""),
               "agent_state_at_assignment": state, "probation_remaining": decision.get("probation_remaining"),
               "assignment_reason": e.reason, "bytes": int(e.raw.get("bytes") or 0),
               "previous_agent": prev_agent, "previous_agent_truth": truth.get(prev_agent, ""), "cause": cause,
               "cause_event_type": ev.type if ev else "", "cause_status": ev.status if ev else "",
               "cause_reason": ev.reason if ev else "", "cause_t_rel_s": rel(ev.time) if ev else None,
               "agent_log_error": err}
        retries.append(row)
        c = by_cause.setdefault(cause, {"count": 0, "bytes": 0})
        c["count"] += 1
        c["bytes"] += row["bytes"]
    file_bytes = run_json_file_bytes(d)
    frozen = retransmission(events, sel["run_id"], file_bytes)
    if sum(r["bytes"] for r in retries) != frozen.retransmitted_bytes_total:
        raise Inconsistent(f"{sel['run_id']}: retry bytes {sum(r['bytes'] for r in retries)} != trustan {frozen.retransmitted_bytes_total}")
    probation_all = [e for e in assignments if (e.metrics.get("decision") or {}).get("state") == "probation"]
    cause_rows = []
    for cause, (etype, fields, code) in CAUSES.items():
        c = by_cause.get(cause, {"count": 0, "bytes": 0})
        cause_rows.append({"run_id": sel["run_id"], "condition_id": sel["condition_id"], "category": cause, "count": c["count"],
                           "bytes": c["bytes"], "events_jsonl": etype, "fields": fields, "sut_code": code})
    cause_rows.append({"run_id": sel["run_id"], "condition_id": sel["condition_id"], "category": "probation_assignments_all_attempts",
                       "count": len(probation_all), "bytes": sum(int(e.raw.get("bytes") or 0) for e in probation_all),
                       "events_jsonl": "assignment", "fields": "metrics.decision.state=probation (any attempt)",
                       "sut_code": "internal/scheduler/scheduler.go:1197-1209, :505"})
    cause_rows.append({"run_id": sel["run_id"], "condition_id": sel["condition_id"], "category": "probation_assignments_retries",
                       "count": sum(1 for r in retries if r["agent_state_at_assignment"] == "probation"),
                       "bytes": sum(r["bytes"] for r in retries if r["agent_state_at_assignment"] == "probation"),
                       "events_jsonl": "assignment", "fields": "attempt>=2 and metrics.decision.state=probation", "sut_code": ""})
    cause_rows.append({"run_id": sel["run_id"], "condition_id": sel["condition_id"], "category": "scheduler_initiated_reassignment",
                       "count": 0, "bytes": 0, "events_jsonl": "", "fields": "no such path in the SUT (no hedging / slow-agent reassignment)",
                       "sut_code": SUT})
    reasons = {}
    for e in assignments:
        reasons[e.reason] = reasons.get(e.reason, 0) + 1
    # result statuses per agent
    status_rows = {}
    for e in events:
        if e.type in ("result", "timeout"):
            k = (e.agent_id, e.type, e.status, e.reason)
            status_rows[k] = status_rows.get(k, 0) + 1
    statuses = [{"run_id": sel["run_id"], "condition_id": sel["condition_id"], "agent": a, "agent_truth": truth.get(a, ""),
                 "event_type": t, "status": s, "reason": r, "count": n} for (a, t, s, r), n in sorted(status_rows.items())]
    # 2. malicious agent timeline
    timeline = []
    for agent in sorted(a for a, t in truth.items() if t in MALICIOUS):
        for e in events:
            if e.agent_id != agent or e.type not in ("assignment", "result", "timeout", "quarantine", "agent_state_transition",
                                                      "agent_revocation_enforced"):
                continue
            chunk, attempt = key(e)
            decision = e.metrics.get("decision") or {}
            note = ""
            if e.type == "assignment" and decision.get("state") == "probation":
                note = "probation assignment"
            if e.type == "quarantine":
                note = f"quarantined until {e.metrics.get('until')}"
            timeline.append({"run_id": sel["run_id"], "condition_id": sel["condition_id"], "agent": agent, "t_rel_s": rel(e.time),
                             "event": e.type, "chunk": chunk if e.type in ("assignment", "result", "timeout") else "",
                             "attempt": attempt if e.type in ("assignment", "result", "timeout") else "",
                             "status": decision.get("state", "") if e.type == "assignment" else e.status,
                             "reason": e.reason, "note": note})
            if e.type == "quarantine":
                until = e.metrics.get("until")
                try:
                    tu = parse_time(until) if isinstance(until, str) else None
                except ValueError:
                    tu = None
                if tu is not None and tu <= events[-1].time:
                    timeline.append({"run_id": sel["run_id"], "condition_id": sel["condition_id"], "agent": agent,
                                     "t_rel_s": rel(tu), "event": "quarantine_expiry (derived)", "chunk": "", "attempt": "",
                                     "status": "probation", "reason": "quarantine_cooldown_elapsed",
                                     "note": "from quarantine.metrics.until; the probation transition is not written to events.jsonl"})
    timeline.sort(key=lambda r: (r["agent"], r["t_rel_s"]))
    # 3. reassignment chunks, cross-checked against descriptive.reassignment_rows
    chunks = reassignment_chunks(events)
    view = {"run_id": sel["run_id"], "dir": d, "request": req}
    ref = D.reassignment_rows(view, events)
    for cause in ("security", "transport_or_timeout", "write_failed"):
        for cls, col in (("other_agent", "other_agent"), ("same_agent", "same_agent"), ("never_completed", "never_completed")):
            mine = sum(1 for c in chunks if c["first_failure_cause"] == cause and c["class"] == cls)
            if mine != ref[f"{cause}_{col}"]:
                raise Inconsistent(f"{sel['run_id']}: {cause}_{col} {mine} != descriptive {ref[f'{cause}_{col}']}")
        if sum(1 for c in chunks if c["first_failure_cause"] == cause) != ref[f"{cause}_reassigned"]:
            raise Inconsistent(f"{sel['run_id']}: {cause}_reassigned differs from descriptive.reassignment_rows")
    chunk_rows = [{"run_id": sel["run_id"], "condition_id": sel["condition_id"], "chunk": c["chunk"],
                   "first_failure_cause": c["first_failure_cause"], "first_failure_t_rel_s": rel(c["first_failure_time"]),
                   "failures": "; ".join(f"{ag}({truth.get(ag, '')}):{r.type}/{r.status}/{r.reason}@{rel(t)}" for t, _, ag, r in c["failures"]),
                   "failed_agents": " ".join(c["failed_agents"]), "completed_by": c["completed_by"] or "",
                   "completed_by_truth": truth.get(c["completed_by"] or "", ""), "completed_t_rel_s": rel(c["completed_time"]),
                   "class": c["class"], "in_rate": c["in_rate"]} for c in chunks]
    den = [c for c in chunks if c["in_rate"]]
    num = [c for c in den if c["class"] == "other_agent"]
    iso = D.isolation_rows(view, events)
    isolated = [r for r in iso if r["status"] == "isolated"]
    after = isolated[0]["assignments_to_agent_after"] if isolated else None
    if isolated:
        tq = min(e.time for e in events if e.type == "quarantine" and e.agent_id == isolated[0]["agent_id"])
        mine_after = sum(1 for e in assignments if e.time > tq and e.agent_id == isolated[0]["agent_id"])
        if mine_after != after:
            raise Inconsistent(f"{sel['run_id']}: assignments after isolation {mine_after} != descriptive {after}")
    explain = {"run_id": sel["run_id"], "condition_id": sel["condition_id"], "file_bytes": file_bytes,
               "retry_assignments": len(retries), "retransmitted_bytes_total": frozen.retransmitted_bytes_total,
               "retransmission_ratio_total": frozen.ratio_total,
               "write_failed_retry_bytes": frozen.write_failed_retry_bytes,
               "retransmission_ratio_confirmatory": frozen.ratio_confirmatory,
               **{f"retries_{k}": by_cause.get(k, {}).get("count", 0) for k in CAUSES},
               "reassigned_chunks_denominator": len(den), "completed_by_other_agent_numerator": len(num),
               "reassignment_other_agent_rate": (len(num) / len(den)) if den else None,
               "denominator_chunks": " ".join(str(c["chunk"]) for c in den),
               "numerator_chunks": " ".join(str(c["chunk"]) for c in num),
               "not_by_other_agent": "; ".join(f"{c['chunk']}:{c['class']}:{c['completed_by'] or '-'}" for c in den if c["class"] != "other_agent"),
               "isolated_agent": isolated[0]["agent_id"] if isolated else "",
               "assignments_to_isolated_after": after,
               "probation_assignments": len(probation_all),
               "assignment_reasons": "; ".join(f"{k} {v}" for k, v in sorted(reasons.items()))}
    return retries, cause_rows, statuses, timeline, chunk_rows, explain


def median_with_values(rows, metric):
    vals = [r[metric] for r in rows if r[metric] is not None]
    return {"metric": metric, "n": len(vals), "median": statistics.median(vals) if vals else None,
            "per_run_values": " ".join(f"{v:.6g}" for v in vals)}


def main(argv=None):
    p = argparse.ArgumentParser(description=BANNER)
    for name in ("--supplement-attempts", "--formal-attempts", "--plan", "--supplement-parameters", "--out"):
        p.add_argument(name, required=True)
    p.add_argument("--config", default=str(ANALYSIS / "hypotheses-s2.json"))
    a = p.parse_args(argv)
    out = Path(a.out)
    if out.exists():
        print("refusing: output directory exists: " + str(out), file=sys.stderr)
        return 2
    try:
        config = A.read_json(a.config)
        rows = A.plan_rows(a.plan)
        netem_planned, control_planned = A.planned_sets(rows)
        budgets = A.locked_budgets(a.supplement_parameters, config)
        problems = []
        sup_root, formal_root = Path(a.supplement_attempts), Path(a.formal_attempts)
        if sup_root.resolve() == formal_root.resolve():
            raise A.Refused("--supplement-attempts and --formal-attempts are the same directory")
        if sup_root.name != A.SUPPLEMENT_PARENT:
            problems.append(f"{sup_root}: the supplement attempt root must be named {A.SUPPLEMENT_PARENT}")
        selected = A.select(sup_root, netem_planned, "s2-supplement", config, budgets, {}, problems)
        selected += A.select(formal_root, control_planned, "s2", config, budgets, {}, problems)
        if problems:
            raise A.Refused("\n  ".join(problems))
    except A.Refused as e:
        print("DIAGNOSIS_REFUSED (nothing written):\n  " + str(e), file=sys.stderr)
        return 3
    try:
        parts = [diagnose(s) for s in selected]
    except (S2AnalysisError, EvidenceError, Inconsistent) as e:
        print("DIAGNOSIS_STOPPED (nothing written): " + str(e), file=sys.stderr)
        return 4
    retries = [r for x in parts for r in x[0]]
    causes = [r for x in parts for r in x[1]]
    statuses = [r for x in parts for r in x[2]]
    timeline = [r for x in parts for r in x[3]]
    chunks = [r for x in parts for r in x[4]]
    explain = [x[5] for x in parts]
    conds = list(A.NETEM) + [A.CONTROL]
    by_cond = []
    for cid in conds:
        rs = [r for r in explain if r["condition_id"] == cid]
        for metric in ("retransmission_ratio_total", "retransmission_ratio_confirmatory", "retry_assignments",
                       *[f"retries_{k}" for k in CAUSES], "reassigned_chunks_denominator", "completed_by_other_agent_numerator",
                       "reassignment_other_agent_rate", "assignments_to_isolated_after", "probation_assignments"):
            by_cond.append({"condition_id": cid, **median_with_values(rs, metric)})
    definitions = [
        {"metric": "retransmission_ratio_total (supplement: median over the condition's runs)",
         "definition": "sum of assignment bytes with attempt >= 2 / run.json file_size_mb * 2^20",
         "where": where("trustan/s2.py", "def retransmission(") + ", " + where("trustan/s2.py", "def run_json_file_bytes(")
         + ", per run " + where("supplement/s2_supplement_analysis.py", '"retransmission_ratio_confirmatory": retx.ratio_confirmatory')},
        {"metric": "reassignment_other_agent_rate (median over runs of the per-run rate)",
         "definition": "per run: chunks whose first failure is a security failure or a timeout/agent-reported failure and which were "
                       "assigned again afterwards (denominator); of those, chunks whose first accepted completion came from an agent "
                       "that never failed that chunk (numerator). write_failed-first chunks are left out",
         "where": where("descriptive/s2_descriptive.py", "def reassignment_rows(") + ", "
         + where("supplement/s2_supplement_analysis.py", "denom = reas[")},
        {"metric": "assignments_to_isolated_after (median over runs)",
         "definition": "assignments to the isolated malicious agent after its first quarantine event (the 13.20 definition)",
         "where": where("descriptive/s2_descriptive.py", "def isolation_rows(") + ", "
         + where("supplement/s2_supplement_analysis.py", '"assignments_to_isolated_after"')},
        {"metric": "security failure", "definition": "result rejected with a reason other than write_failed, or ignored with a receipt error",
         "where": where("descriptive/s2_descriptive.py", "def is_security_failure(")},
    ]
    out.mkdir(parents=True)
    A.write_csv(out / "retransmission_per_assignment.csv", retries,
                ["run_id", "condition_id", "chunk", "attempt", "t_rel_s", "agent", "agent_truth", "agent_state_at_assignment",
                 "probation_remaining", "assignment_reason", "bytes", "previous_agent", "previous_agent_truth", "cause",
                 "cause_event_type", "cause_status", "cause_reason", "cause_t_rel_s", "agent_log_error"])
    A.write_csv(out / "retransmission_causes_per_run.csv", causes,
                ["run_id", "condition_id", "category", "count", "bytes", "events_jsonl", "fields", "sut_code"])
    A.write_csv(out / "result_status_per_run.csv", statuses,
                ["run_id", "condition_id", "agent", "agent_truth", "event_type", "status", "reason", "count"])
    A.write_csv(out / "malicious_timeline.csv", timeline,
                ["run_id", "condition_id", "agent", "t_rel_s", "event", "chunk", "attempt", "status", "reason", "note"])
    A.write_csv(out / "reassignment_chunks.csv", chunks,
                ["run_id", "condition_id", "chunk", "first_failure_cause", "first_failure_t_rel_s", "failures", "failed_agents",
                 "completed_by", "completed_by_truth", "completed_t_rel_s", "class", "in_rate"])
    A.write_csv(out / "metric_explanation_per_run.csv", explain)
    A.write_csv(out / "metric_explanation_by_condition.csv", by_cond, ["condition_id", "metric", "n", "median", "per_run_values"])
    A.write_csv(out / "code_references.csv",
                [{"source": f"{SUT}: {f}", "content": c} for f, c in GO_REFERENCES]
                + [{"source": d["where"], "content": d["metric"] + ": " + d["definition"]} for d in definitions], ["source", "content"])
    md = ["# Netem supplement: diagnosis of the retransmission and reassignment metrics", "", BANNER, "",
          f"SUT read for the cause names: {SUT}. Times are seconds after the run's first assignment.", "",
          "## Definitions", ""]
    md += [f"- **{d['metric']}**: {d['definition']} ({d['where']})." for d in definitions]
    md += ["", "## Per condition (median over runs; per-run values in order)", "", "| condition | metric | median | per-run values |", "|---|---|---|---|"]
    g = lambda v: "" if v is None else f"{v:.6g}"  # noqa: E731
    md += [f"| {r['condition_id']} | {r['metric']} | {g(r['median'])} | {r['per_run_values']} |"
           for r in by_cond if r["metric"] in ("retransmission_ratio_total", "retry_assignments", "retries_receiver_rejected_security",
                                               "retries_agent_reported_failure", "retries_lease_timeout", "retries_receiver_write_failed",
                                               "retries_unexplained", "reassigned_chunks_denominator",
                                               "completed_by_other_agent_numerator", "reassignment_other_agent_rate",
                                               "assignments_to_isolated_after", "probation_assignments")]
    md += ["", "## Per run", "", "| run | retries by cause | ratio | other-agent num/den | not by another agent (chunk:class:by) | after isolation | probation |",
           "|---|---|---|---|---|---|---|"]
    for r in explain:
        rc = ", ".join(f"{k} {r['retries_' + k]}" for k in CAUSES if r["retries_" + k])
        md.append(f"| {r['run_id']} | {rc or 'none'} | {r['retransmission_ratio_total']:.6g} | "
                  f"{r['completed_by_other_agent_numerator']}/{r['reassigned_chunks_denominator']} | {r['not_by_other_agent'] or '-'} | "
                  f"{'' if r['assignments_to_isolated_after'] is None else r['assignments_to_isolated_after']} | {r['probation_assignments']} |")
    md += ["", "Files: retransmission_per_assignment.csv (every attempt >= 2 with the event that ended the previous attempt and, "
           "for agent-reported failures, the agent log's error text), retransmission_causes_per_run.csv, result_status_per_run.csv, "
           "malicious_timeline.csv, reassignment_chunks.csv, metric_explanation_*.csv, code_references.csv."]
    (out / "DIAGNOSIS.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    summary = {"schema": "s2-netem-supplement-diagnosis-v1", "banner": BANNER, "sut": SUT,
               "runs": {cid: sum(1 for r in explain if r["condition_id"] == cid) for cid in conds},
               "retries_by_cause": {cid: {k: sum(r["retries_" + k] for r in explain if r["condition_id"] == cid) for k in CAUSES} for cid in conds},
               "definitions": definitions,
               "inputs": {"plan_sha256": A.sha(a.plan), "supplement_parameters_sha256": A.sha(a.supplement_parameters),
                          "config_sha256": A.sha(a.config)},
               "code_sha256": {"supplement/s2_supplement_diagnosis.py": A.sha(Path(__file__)),
                               "supplement/s2_supplement_analysis.py": A.sha(HERE / "s2_supplement_analysis.py"),
                               **{f: A.sha(ANALYSIS / f) for f in A.FROZEN_CODE}},
               "third_party_modules_loaded": sorted(m for m in ("numpy", "scipy", "matplotlib", "pandas") if m in sys.modules)}
    (out / "SUMMARY.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    files = sorted(x for x in out.iterdir() if x.is_file() and x.name != "SHA256SUMS")
    (out / "SHA256SUMS").write_text("".join(f"{A.sha(x)}  {x.name}\n" for x in files), encoding="utf-8")
    print("DIAGNOSIS_DONE", out, "runs", len(explain), "retry assignments", len(retries), "SHA256SUMS", A.sha(out / "SHA256SUMS"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
