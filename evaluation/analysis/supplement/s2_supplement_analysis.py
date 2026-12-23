#!/usr/bin/env python3
"""S2 netem supplement analysis (lock records 13.21 and 13.22): X32 delay50,
X33 loss05 and X34 rate20 (plan.csv rows 401-415), DESCRIPTIVE ONLY: no
tests, no p-values, not part of the Holm family, never merged with the
formal data. The formal control B01 is only listed side by side.

Standard library only (DC has no numpy); runs with `python3 -I -X utf8 -B`.
The section 7 metrics come from the frozen analysis code, called read-only:
trustan.runs.load_run, trustan.metrics.run_metrics, trustan.s2.run_extras and
trustan.s2.condition_summary (none of them imports numpy; trustan.hypotheses
and trustan.stats are never imported). The CPU, isolation, reassignment and
BLAKE3 definitions are those of the 13.20 descriptive supplement
(descriptive/s2_descriptive.py, also read-only).

Selection (any failure refuses the whole analysis; nothing is written):
  supplement (--supplement-attempts, the directory must be named
  attempts-supplement):
    * plan.csv has the locked SHA-256; its rows 401-415 are the 15 planned runs
      (5 each of X32, X33, X34) and attempt-map.json has no other non-pilot row;
    * every planned run has a selected attempt whose request.json has kind
      s2-supplement, the same run_id and planned_run_id, the plan SHA-256 and
      exactly the plan row;
    * run.json PASS/FAIL; orchestration.json effective_outcome equal,
      analysis_eligible true, batch_validation VERIFIED, raw_run_json_sha256
      equal to run.json; the batch map has export_permitted true and lists the
      run VERIFIED, eligible, same outcome and SHA-256;
    * netem-summary.json effective true, every validity check true, profile
      equal to the row's budget class;
    * run.json labels equal the condition table of hypotheses-s2.json; budget
      equal to the locked S2-SUPPLEMENT-PARAMETERS.json budget of its class;
      trustan.runs.load_run keeps the run valid with the same outcome.
  control (--formal-attempts): the 5 B01 rows of the same plan, by the same
  rule with kind s2, the lock appendix centre budget and no netem file; B01
  must equal the netem rows in every plan field except the condition, phase,
  variant, budget class, repetition, seed and run_id.
Pilots, the n1 INCOMPLETE pilot 42 and every other attempt directory of the
supplement root appear only in excluded_attempts.csv.

usage (DC):
  python3 -I -X utf8 -B s2_supplement_analysis.py \\
      --supplement-attempts /root/capstone-demo/s2/attempts-supplement \\
      --formal-attempts /root/capstone-demo/s2/attempts \\
      --plan /root/capstone-demo/s2/orch/plan.csv \\
      --supplement-parameters /root/capstone-demo/s2/orch/S2-SUPPLEMENT-PARAMETERS.json \\
      --out NEW_DIR  [--config ../hypotheses-s2.json]
exit: 0 written; 2 usage or output directory exists; 3 input refused; 4 a
frozen consistency check failed (trustan S2AnalysisError / EvidenceError).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ANALYSIS = HERE.parent
sys.path.insert(0, str(ANALYSIS))
from trustan.events import EvidenceError  # noqa: E402  frozen, read only
from trustan.metrics import run_metrics  # noqa: E402
from trustan.runs import load_run  # noqa: E402
from trustan.s2 import S2AnalysisError, condition_summary, run_extras  # noqa: E402
from descriptive import s2_descriptive as D  # noqa: E402  13.20 definitions, read only

BANNER = ("Descriptive supplement (lock records 13.21/13.22), not part of the pre-registered analysis: "
          "no hypothesis tests, no p-values, not in the Holm family, not merged with the formal data.")
OFFLOAD_NOTE = ("netem runs (X32-X34) ran with GRO and rx-gro-hw switched OFF on DC eth0; "
                "the control runs (B01) ran with both ON")
PLAN_SHA256 = "4b2773e78d4d03fd8e70dfda40de89714bd6ab2dc803fa243ffb3c0116c0f34d"
PLAN_POSITIONS = range(401, 416)          # 1-based data rows of plan.csv
NETEM = {"X32": "netem-delay50", "X33": "netem-loss05", "X34": "netem-rate20"}
CONTROL = "B01"
PER_CONDITION = 5
SUPPLEMENT_PARENT = "attempts-supplement"
INT_KEYS = ("repetition", "seed", "lease_seconds", "file_mib", "chunk_kib", "agents")
SAME_AS_CONTROL = ("scenario", "mode", "flag_set", "lease_seconds", "file_mib", "chunk_kib", "agents",
                   "fixture", "stale_fixture", "scheduler_config", "scheduler_config_sha256")
REQUIRED = ("run.json", "events.jsonl", "orchestration.json", "request.json")
UNVERIFIABLE = "SG_BATCH_UNVERIFIABLE_SEALED"
FROZEN_CODE = ("trustan/__init__.py", "trustan/events.py", "trustan/metrics.py", "trustan/quality.py",
               "trustan/runs.py", "trustan/s2.py", "descriptive/s2_descriptive.py")
METRICS = (  # metric key, label (section 7 / 13.20)
    ("completion_seconds", "completion time (s), first assignment -> verified final"),
    ("verified_throughput_mib_s", "verified throughput (MiB/s) = accepted bytes / completion time"),
    ("retransmission_ratio_confirmatory", "retransmission ratio, confirmatory (write_failed retries excluded)"),
    ("retransmission_ratio_total", "retransmission ratio, total"),
    ("timeouts", "lease timeouts"),
    ("write_failed", "Receiver write_failed results"),
    ("detection_rate", "detection rate = detected / (detected + missed)"),
    ("isolation_latency_s", "isolation latency (s), first security failure -> quarantine (malicious agents)"),
    ("security_failures_before_quarantine", "security failures before quarantine"),
    ("reassignment_other_agent_rate", "reassigned chunks completed by another agent (security + timeout causes)"),
    ("assignments_to_isolated_after", "assignments to the isolated agent after quarantine"),
    ("receiver_blake3_chunk_hash_s", "Receiver BLAKE3 chunk hashing time (s)"),
    ("receiver_blake3_share_of_completion", "Receiver BLAKE3 time / completion time"),
    ("receiver_final_hash_s", "Receiver final hash time (s)"),
)


class Refused(Exception):
    """The inputs do not satisfy the selection rule; nothing is written."""


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


# ------------------------------------------------------------------ inputs
def plan_rows(path):
    """{position: row} of the locked plan (ints as dc_single stores them)."""
    if sha(path) != PLAN_SHA256:
        raise Refused(f"plan.csv SHA-256 {sha(path)} is not the locked {PLAN_SHA256}")
    with open(path, encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    out = {}
    for pos, row in enumerate(rows, 1):
        r = dict(row)
        for k in INT_KEYS:
            r[k] = int(r[k])
        out[pos] = r
    return out


def planned_sets(rows):
    netem = {rows[p]["run_id"]: rows[p] for p in PLAN_POSITIONS}
    control = {r["run_id"]: r for r in rows.values() if r["condition_id"] == CONTROL}
    problems = []
    counts = {}
    for r in netem.values():
        counts[r["condition_id"]] = counts.get(r["condition_id"], 0) + 1
        if NETEM.get(r["condition_id"]) != r["budget_class"] or r["phase"] != "5-netem":
            problems.append(f"plan row {r['run_id']}: not a netem row of phase 5-netem")
    if counts != {c: PER_CONDITION for c in NETEM}:
        problems.append(f"plan rows 401-415 per condition {counts}, expected 5 each of {sorted(NETEM)}")
    if len(control) != PER_CONDITION:
        problems.append(f"plan has {len(control)} {CONTROL} rows, expected {PER_CONDITION}")
    shapes = {tuple(r[k] for k in SAME_AS_CONTROL) for r in list(netem.values()) + list(control.values())}
    if len(shapes) != 1:
        problems.append(f"{CONTROL} rows and the netem rows differ in a plan field other than the netem variant "
                        f"({', '.join(SAME_AS_CONTROL)})")
    if problems:
        raise Refused("; ".join(problems))
    return netem, control


def locked_budgets(params_path, config):
    p = read_json(params_path)
    if p.get("status") != "locked":
        raise Refused(f"{params_path}: status {p.get('status')!r}, not locked")
    budgets = dict(p.get("budgets_seconds") or {})
    missing = [c for c in NETEM.values() if not isinstance(budgets.get(c), (int, float)) or isinstance(budgets.get(c), bool)]
    centre = (config.get("s2_locked_parameters") or {}).get("budgets_seconds", {}).get("centre")
    if missing or not isinstance(centre, (int, float)) or isinstance(centre, bool):
        raise Refused(f"locked budgets missing: {missing or ''} {'' if isinstance(centre, (int, float)) else 'centre'}".strip())
    budgets["centre"] = centre
    return budgets


def select(root, planned, kind, config, budgets, batch_maps, problems):
    """Selected attempts of the planned rows under root; problems appended."""
    root = Path(root)
    try:
        mapping = read_json(root / "attempt-map.json")
    except (OSError, ValueError) as e:
        problems.append(f"{root}: attempt-map.json unreadable ({e.__class__.__name__})")
        return []
    if mapping.get("schema") != "formal-attempt-map-v1":
        problems.append(f"{root}: attempt-map.json is not formal-attempt-map-v1")
        return []
    items = mapping.get("planned", {})
    if kind == "s2-supplement":
        extra = sorted(p for p in items if not p.startswith("S2-PILOT-") and p not in planned)
        if extra:
            problems.append(f"{root}: attempt-map.json has non-pilot rows outside plan rows 401-415: {', '.join(extra)}")
    table = config["s2_conditions"]
    chosen = []
    for planned_id, row in sorted(planned.items()):
        run_id = (items.get(planned_id) or {}).get("selected_attempt")
        if not run_id:
            problems.append(f"{planned_id}: no selected attempt in {root}")
            continue
        found = check_attempt(root, planned_id, run_id, row, kind, table, budgets, batch_maps)
        problems += found
        if not found:
            chosen.append({"run_id": run_id, "planned_run_id": planned_id, "dir": root / run_id, "row": row,
                           "condition_id": row["condition_id"], "request": read_json(root / run_id / "request.json"),
                           "root": "supplement" if kind == "s2-supplement" else "formal"})
    return chosen


def check_attempt(root, planned_id, run_id, row, kind, table, budgets, batch_maps):
    d = root / run_id
    need = REQUIRED + (("netem-summary.json",) if kind == "s2-supplement" else ())
    missing = [f for f in need if not (d / f).is_file()]
    if missing:
        return [f"{run_id}: missing {', '.join(missing)}"]
    try:
        req, raw, outer = read_json(d / "request.json"), read_json(d / "run.json"), read_json(d / "orchestration.json")
        summary = read_json(d / "netem-summary.json") if kind == "s2-supplement" else None
    except ValueError as e:
        return [f"{run_id}: unreadable JSON ({e})"]
    p = []
    if req.get("kind") != kind or req.get("run_id") != run_id or req.get("planned_run_id") != planned_id:
        p.append(f"{run_id}: request.json kind/run_id/planned_run_id is not {kind}/{run_id}/{planned_id}")
    if req.get("plan_sha256") != PLAN_SHA256 or req.get("row") != row:
        p.append(f"{run_id}: request.json plan SHA-256 or row differs from the locked plan row")
    if raw.get("outcome") not in ("PASS", "FAIL") or raw.get("run_id") != run_id:
        p.append(f"{run_id}: run.json outcome {raw.get('outcome')!r} / run_id {raw.get('run_id')!r}")
    raw_sha = sha(d / "run.json")
    if outer.get("effective_outcome") != raw.get("outcome") or outer.get("analysis_eligible") is not True \
            or outer.get("batch_validation") != "VERIFIED" or outer.get("raw_run_json_sha256") != raw_sha:
        p.append(f"{run_id}: orchestration.json not VERIFIED/analysis_eligible/consistent (effective "
                 f"{outer.get('effective_outcome')!r}, eligible {outer.get('analysis_eligible')!r}, "
                 f"validation {outer.get('batch_validation')!r})")
    batch = req.get("sg_batch_id", "")
    if batch not in batch_maps:
        path = root / f"batch-map-{batch}.json"
        try:
            batch_maps[batch] = (read_json(path), sha(path)) if path.is_file() else (None, None)
        except ValueError:
            batch_maps[batch] = (None, None)
    bm = batch_maps[batch][0]
    entry = next((r for r in (bm or {}).get("runs", []) if r.get("run_id") == run_id), None)
    if not bm or bm.get("export_permitted") is not True:
        p.append(f"{run_id}: batch map of {batch} missing or export_permitted is not true")
    elif not entry or entry.get("validation") != "VERIFIED" or entry.get("analysis_eligible") is not True \
            or entry.get("effective_outcome") != raw.get("outcome") or entry.get("raw_run_json_sha256") != raw_sha:
        p.append(f"{run_id}: batch map of {batch} does not list it VERIFIED/eligible with the same outcome and run.json SHA-256")
    cond = table.get(row["condition_id"])
    if cond is None or (raw.get("scenario"), raw.get("mode"), raw.get("variant")) != (cond["scenario"], cond["mode"], cond["variant"]):
        p.append(f"{run_id}: run.json labels differ from condition {row['condition_id']} of hypotheses-s2.json")
    budget = budgets.get(row["budget_class"])
    if raw.get("budget_seconds") != budget:
        p.append(f"{run_id}: budget_seconds {raw.get('budget_seconds')!r} is not the locked {budget!r} of {row['budget_class']}")
    if kind == "s2-supplement":
        if root.name != SUPPLEMENT_PARENT:
            p.append(f"{run_id}: supplement attempt outside a directory named {SUPPLEMENT_PARENT}")
        checks = summary.get("validity_checks") or {}
        if summary.get("effective") is not True or not checks or not all(v is True for v in checks.values()) \
                or summary.get("profile") != row["budget_class"]:
            p.append(f"{run_id}: netem-summary.json not effective for {row['budget_class']} "
                     f"(effective {summary.get('effective')!r}, profile {summary.get('profile')!r})")
    elif (d / "netem-summary.json").exists():
        p.append(f"{run_id}: control run carries a netem-summary.json")
    if not p:
        run = load_run(d)
        if not run.valid or run.outcome != raw.get("outcome"):
            p.append(f"{run_id}: trustan.runs.load_run judges it {run.outcome} ({run.incomplete_reason})")
    return p


def excluded_attempts(root, chosen):
    out = []
    for d in sorted(p for p in Path(root).iterdir() if p.is_dir() and p.name not in chosen):
        if not (d / "request.json").is_file():
            continue
        try:
            req = read_json(d / "request.json")
            raw = read_json(d / "run.json") if (d / "run.json").is_file() else {}
            outer = read_json(d / "orchestration.json") if (d / "orchestration.json").is_file() else {}
        except ValueError:
            req, raw, outer = {}, {}, {}
        if req.get("kind") == "s2-supplement-pilot" or str(req.get("planned_run_id", "")).startswith("S2-PILOT-"):
            reason = "pilot"
        elif outer.get("batch_validation") == UNVERIFIABLE:
            reason = "sg_batch_unverifiable_sealed"
        else:
            reason = "not_selected"
        out.append({"run_id": d.name, "planned_run_id": req.get("planned_run_id", ""), "kind": req.get("kind", ""),
                    "sg_batch_id": req.get("sg_batch_id", ""), "raw_outcome": raw.get("outcome", ""),
                    "effective_outcome": outer.get("effective_outcome", ""),
                    "incomplete_reason": raw.get("incomplete_reason", "") if raw.get("outcome") == "INCOMPLETE" else "",
                    "batch_validation": outer.get("batch_validation", ""), "reason": reason})
    return out


# ----------------------------------------------------------------- metrics
def per_run(sel, config):
    """Section 7 values of one selected run (frozen trustan + 13.20 definitions)."""
    d = sel["dir"]
    run = load_run(d)
    m = run_metrics(run, quarantine_penalty=int(config.get("quarantine_penalty", 6)), penalties=config.get("penalties") or None)
    x = run_extras(m)
    events = run.events
    retx, req, det = x["retransmission"], x["requeue"], x["detection"]
    completion = m.completion_seconds
    verified = completion is not None
    view = {"run_id": sel["run_id"], "dir": d, "request": sel["request"]}
    iso = D.isolation_rows(view, events)
    reas = D.reassignment_rows(view, events)
    crypto = D.crypto_row(view, events)
    malicious = [a for a in m.agents.values() if not a.honest]
    latencies = [a.security_failure_to_quarantine_seconds for a in malicious if a.security_failure_to_quarantine_seconds is not None]
    isolated = [r for r in iso if r["status"] == "isolated"]
    denom = reas["security_reassigned"] + reas["transport_or_timeout_reassigned"]
    num = reas["security_other_agent"] + reas["transport_or_timeout_other_agent"]
    blake3 = crypto["chunk_hash_s"] if crypto.get("status") == "ok" else None
    row = {"run_id": sel["run_id"], "condition_id": sel["condition_id"], "root": sel["root"],
           "sg_batch_id": sel["request"].get("sg_batch_id", ""), "outcome": run.outcome,
           "completion_seconds": completion,
           "verified_throughput_mib_s": (retx.file_bytes / (1 << 20) / completion) if verified and completion else None,
           "retransmission_ratio_confirmatory": retx.ratio_confirmatory, "retransmission_ratio_total": retx.ratio_total,
           "retransmitted_bytes_total": retx.retransmitted_bytes_total,
           "timeouts": req["timeouts"], "write_failed": req["write_failed"], "requeues": req["requeues"],
           "requeue_identity_holds": req["holds"],
           "injections": det.injections if det else None, "detected": det.detected if det else None,
           "missed": det.missed if det else None, "undetermined": det.undetermined if det else None,
           "detection_rate": det.rate if det else None,
           "malicious_agents": len(malicious), "malicious_quarantined": sum(1 for a in malicious if a.quarantined),
           "honest_quarantined": sum(1 for a in m.agents.values() if a.honest and a.quarantined),
           "isolation_latency_s": min(latencies) if latencies else None,
           "security_failures_before_quarantine": isolated[0]["security_failures_before_quarantine"] if isolated else None,
           "assignments_to_isolated_after": isolated[0]["assignments_to_agent_after"] if isolated else None,
           "isolation_status": ";".join(f"{r['agent_id']}:{r['status']}" for r in iso),
           "reassigned_chunks": denom, "reassigned_other_agent": num,
           "reassignment_other_agent_rate": (num / denom) if denom else None,
           "receiver_blake3_chunk_hash_s": blake3,
           "receiver_blake3_share_of_completion": (blake3 / completion) if blake3 is not None and completion else None,
           "receiver_final_hash_s": crypto.get("final_hash_s"), "crypto_status": crypto.get("status")}
    cpu = []
    specs = sel["request"]["s2"]["agents"]
    roles = [("nats", "nats", ""), ("receiver", "receiver", "")] + [(f"a{i}", s[0], s[1]) for i, s in enumerate(specs)]
    for role, name, truth in roles:
        seconds, flag, _ = D.counter_pair(d, role)
        cls = role if role in ("nats", "receiver") else ("agent:honest" if truth == "honest" else "agent:" + name)
        cpu.append({"run_id": sel["run_id"], "condition_id": sel["condition_id"], "role": role, "component": name,
                    "role_class": cls, "cpu_seconds": seconds, "flag": flag})
    _, lower = D.guard_info(d)
    cpu.append({"run_id": sel["run_id"], "condition_id": sel["condition_id"], "role": "coordinator", "component": "coordinator",
                "role_class": "coordinator (lower bound)", "cpu_seconds": lower,
                "flag": "" if lower is not None else "no_lower_bound"})
    agents = [{"run_id": sel["run_id"], "condition_id": sel["condition_id"], **r} for r in iso]
    return m, row, cpu, agents


def netem_row(sel):
    s = read_json(sel["dir"] / "netem-summary.json")
    mirred, q = s.get("mirred") or {}, s.get("netem_qdisc") or {}
    sent, dropped = q.get("packets"), q.get("dropped")
    before, applied = s.get("connect_ms_before"), s.get("connect_ms_applied")
    nstat = s.get("nstat_delta_host") or {}
    return {"run_id": sel["run_id"], "condition_id": sel["condition_id"], "profile": s.get("profile"),
            "netem": " ".join(s.get("netem") or []), "effective": s.get("effective"),
            "mean_packet_bytes": s.get("mean_packet_bytes"),
            "mirred_bytes": mirred.get("bytes"), "mirred_packets": mirred.get("packets"),
            "netem_sent_bytes": q.get("bytes"), "netem_sent_packets": sent, "netem_dropped": dropped,
            "netem_overlimits": q.get("overlimits"),
            "netem_drop_fraction": (dropped / (sent + dropped)) if isinstance(sent, int) and isinstance(dropped, int) and sent + dropped else None,
            "connect_ms_before": before, "connect_ms_applied": applied,
            "connect_ms_added": (applied - before) if isinstance(before, (int, float)) and isinstance(applied, (int, float)) else None,
            "gro_before_end_after": "/".join(str(s.get(k)) for k in ("gro_before", "gro_end_of_run", "gro_after_clear")),
            "rx_gro_hw_before_end_after": "/".join(str(s.get(k)) for k in ("rx_gro_hw_before", "rx_gro_hw_end_of_run", "rx_gro_hw_after_clear")),
            "route_unchanged": s.get("route_unchanged"),
            "host_TcpRetransSegs_delta": nstat.get("TcpRetransSegs"),
            "summary_schema": s.get("schema")}


def memory_rows(sel):
    p = sel["dir"] / "memory-peak.json"
    if not p.is_file():
        return [{"run_id": sel["run_id"], "condition_id": sel["condition_id"], "role": "", "peak_bytes": None,
                 "sources": "", "samples": None, "errors": "memory-peak.json missing"}]
    try:
        roles = read_json(p).get("roles") or {}
    except ValueError:
        return [{"run_id": sel["run_id"], "condition_id": sel["condition_id"], "role": "", "peak_bytes": None,
                 "sources": "", "samples": None, "errors": "memory-peak.json unreadable"}]
    out = []
    for role, v in sorted(roles.items()):
        peak = v.get("peak_bytes")
        out.append({"run_id": sel["run_id"], "condition_id": sel["condition_id"], "role": role,
                    "peak_bytes": peak if isinstance(peak, int) and not isinstance(peak, bool) else None,
                    "sources": ";".join(v.get("sources") or []), "samples": v.get("samples"),
                    "errors": " | ".join(v.get("errors") or [])})
    return out


def summarize(values):
    return D.summarize(values)  # n, median, Q1, Q3 (statistics.quantiles, inclusive), min, max


def by_group(rows, keys, metric, conditions=None):
    groups = {}
    for r in rows:
        groups.setdefault(tuple(r[k] for k in keys), []).append(r)
    out = []
    for k in sorted(groups, key=lambda t: tuple(str(v) for v in t)):
        if conditions and k[0] not in conditions:
            continue
        s = summarize(r[metric] for r in groups[k])
        out.append({**dict(zip(keys, k)), "metric": metric, **s, "missing": len(groups[k]) - s["n"]})
    return out


def fmt(s):
    if not s["n"]:
        return "n=0"
    g = lambda v: "" if v is None else f"{v:.4g}"  # noqa: E731
    return f"{g(s['median'])} [{g(s['q1'])}, {g(s['q3'])}] (n={s['n']})"


# ------------------------------------------------------------------ output
def write_csv(path, rows, header=None):
    header = header or sorted({k for r in rows for k in r})
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=header, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow({k: ("" if r.get(k) is None else r.get(k)) for k in header})


def jsonable(v):
    if isinstance(v, dict):
        return {str(k): jsonable(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [jsonable(x) for x in v]
    return v


def analyse(a):
    """Everything in memory; raises Refused / S2AnalysisError / EvidenceError."""
    config = read_json(a.config)
    rows = plan_rows(a.plan)
    netem_planned, control_planned = planned_sets(rows)
    budgets = locked_budgets(a.supplement_parameters, config)
    problems, batch_maps_s, batch_maps_f = [], {}, {}
    sup_root, formal_root = Path(a.supplement_attempts), Path(a.formal_attempts)
    if sup_root.resolve() == formal_root.resolve():
        raise Refused("--supplement-attempts and --formal-attempts are the same directory")
    if sup_root.name != SUPPLEMENT_PARENT:
        problems.append(f"{sup_root}: the supplement attempt root must be named {SUPPLEMENT_PARENT}")
    sup = select(sup_root, netem_planned, "s2-supplement", config, budgets, batch_maps_s, problems)
    ctl = select(formal_root, control_planned, "s2", config, budgets, batch_maps_f, problems)
    counts = {}
    for s in sup + ctl:
        counts[s["condition_id"]] = counts.get(s["condition_id"], 0) + 1
    for cid in list(NETEM) + [CONTROL]:
        if counts.get(cid, 0) != PER_CONDITION and not problems:
            problems.append(f"condition {cid}: {counts.get(cid, 0)} selected runs, expected {PER_CONDITION}")
    if problems:
        raise Refused("\n  ".join(problems))
    selected = sup + ctl
    metrics, run_rows, cpu_rows, agent_rows = {}, [], [], []
    for s in selected:
        m, row, cpu, agents = per_run(s, config)
        metrics.setdefault(s["condition_id"], []).append(m)
        run_rows.append(row)
        cpu_rows += cpu
        agent_rows += agents
    trustan_summary = {cid: jsonable(condition_summary(ms)) for cid, ms in sorted(metrics.items())}
    excluded = excluded_attempts(sup_root, {s["run_id"] for s in sup})
    return {"config": config, "budgets": budgets, "sup": sup, "ctl": ctl, "run_rows": run_rows, "cpu_rows": cpu_rows,
            "agent_rows": agent_rows, "trustan_summary": trustan_summary, "excluded": excluded,
            "netem_rows": [netem_row(s) for s in sup], "memory_rows": [r for s in sup for r in memory_rows(s)],
            "batch_maps": {"supplement": {b: v[1] for b, v in sorted(batch_maps_s.items())},
                           "formal": {b: v[1] for b, v in sorted(batch_maps_f.items())}}}


def write_outputs(out, a, r):
    conds = list(NETEM) + [CONTROL]
    out.mkdir(parents=True)
    write_csv(out / "included_runs.csv",
              [{"run_id": s["run_id"], "planned_run_id": s["planned_run_id"], "condition_id": s["condition_id"],
                "root": s["root"], "sg_batch_id": s["request"].get("sg_batch_id", ""),
                "outcome": read_json(s["dir"] / "run.json")["outcome"]} for s in r["sup"] + r["ctl"]],
              ["run_id", "planned_run_id", "condition_id", "root", "sg_batch_id", "outcome"])
    write_csv(out / "excluded_attempts.csv", r["excluded"],
              ["run_id", "planned_run_id", "kind", "sg_batch_id", "raw_outcome", "effective_outcome", "incomplete_reason",
               "batch_validation", "reason"])
    write_csv(out / "metrics_per_run.csv", r["run_rows"])
    summary_rows = []
    for key, label in METRICS:
        for g in by_group(r["run_rows"], ["condition_id"], key, conds):
            summary_rows.append({**g, "label": label})
    write_csv(out / "metrics_by_condition.csv", summary_rows,
              ["condition_id", "metric", "label", "n", "median", "q1", "q3", "min", "max", "missing"])
    write_csv(out / "cpu_per_run_role.csv", r["cpu_rows"],
              ["run_id", "condition_id", "role", "component", "role_class", "cpu_seconds", "flag"])
    cpu_summary = by_group(r["cpu_rows"], ["condition_id", "role_class"], "cpu_seconds")
    write_csv(out / "cpu_by_condition_role.csv", cpu_summary,
              ["condition_id", "role_class", "metric", "n", "median", "q1", "q3", "min", "max", "missing"])
    write_csv(out / "isolation_per_agent.csv", r["agent_rows"])
    # Side by side with the control (no tests).
    head = {c: (f"{c} {NETEM[c]} (GRO+rx-gro-hw OFF)" if c in NETEM else f"{c} control (GRO+rx-gro-hw ON)") for c in conds}
    comp = []
    stats = {(g["condition_id"], g["metric"]): g for g in summary_rows}
    for key, label in METRICS:
        comp.append({"metric": label, **{head[c]: fmt(stats.get((c, key), {"n": 0})) for c in conds}})
    for cls in sorted({g["role_class"] for g in cpu_summary}):
        cell = {g["condition_id"]: g for g in cpu_summary if g["role_class"] == cls}
        comp.append({"metric": f"CPU seconds per run, {cls}", **{head[c]: fmt(cell.get(c, {"n": 0})) for c in conds}})
    write_csv(out / "comparison_vs_B01.csv", comp, ["metric"] + [head[c] for c in conds])
    lines = ["# netem supplement vs. formal control B01 (side by side, no tests)", "",
             f"**{OFFLOAD_NOTE}.** B01 = PM, dual-trust-adaptive, flag set F, 64 MiB (64mib-v2), chunk 256 KiB, "
             "4 agents, lease 10 s: the same plan fields as X32-X34 except the netem variant and budget class.", "",
             "Cells: median [Q1, Q3] (n). " + BANNER, "",
             "| metric | " + " | ".join(head[c] for c in conds) + " |", "|---" * (len(conds) + 1) + "|"]
    lines += ["| " + row["metric"] + " | " + " | ".join(row[head[c]] for c in conds) + " |" for row in comp]
    (out / "COMPARISON.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    write_csv(out / "netem_evidence_per_run.csv", r["netem_rows"])
    ev = []
    for key in ("mean_packet_bytes", "mirred_bytes", "mirred_packets", "netem_dropped", "netem_drop_fraction",
                "connect_ms_before", "connect_ms_applied", "connect_ms_added", "host_TcpRetransSegs_delta"):
        ev += by_group(r["netem_rows"], ["condition_id"], key)
    write_csv(out / "netem_evidence_by_condition.csv", ev,
              ["condition_id", "metric", "n", "median", "q1", "q3", "min", "max", "missing"])
    write_csv(out / "memory_peak_per_run_role.csv", r["memory_rows"],
              ["run_id", "condition_id", "role", "peak_bytes", "sources", "samples", "errors"])
    mem = []
    for g in by_group([x for x in r["memory_rows"] if x["role"]], ["condition_id", "role"], "peak_bytes") + \
            by_group([dict(x, condition_id="X32-X34") for x in r["memory_rows"] if x["role"]], ["condition_id", "role"], "peak_bytes"):
        mem.append({k: g[k] for k in ("condition_id", "role", "n", "median", "max", "missing")})
    write_csv(out / "memory_peak_by_condition_role.csv", mem, ["condition_id", "role", "n", "median", "max", "missing"])
    reasons = {}
    for x in r["excluded"]:
        reasons[x["reason"]] = reasons.get(x["reason"], 0) + 1
    limitations = [
        "DC nstat counters (host_TcpRetransSegs_delta) are host-wide and show only DC's own retransmissions; netem drops "
        "SG->DC packets, which the SG Sender retransmits, so loss05 does not show up there and they are no evidence of loss.",
        OFFLOAD_NOTE + ": netem required per-packet loss, so the comparison with B01 is confounded by the receive offloads.",
        "Memory peaks (memory-peak.json) exist only for the supplement runs; the formal runs, B01 included, recorded none (13.20).",
        "Coordinator CPU is a lower bound (last dc-guard sample); short-lived roles have no end counter (13.20).",
        "netem jitter (delay50) is uniformly distributed (netem default) and may reorder packets; nothing was adjusted.",
        "n = 5 per condition; medians and IQRs only, no tests, no intervals; budgets differ between the netem classes "
        "and the centre class (they bound FAIL, not completion of a PASS run).",
        "The SG Sender's CPU is per batch (13.20) and is not reported per run here.",
    ]
    summary = {"schema": "s2-netem-supplement-analysis-v1", "banner": BANNER, "offload_note": OFFLOAD_NOTE,
               "lock_records": ["13.21", "13.22"], "control_condition": CONTROL,
               "included": {"supplement": len(r["sup"]), "control": len(r["ctl"])},
               "per_condition": {c: sum(1 for s in r["sup"] + r["ctl"] if s["condition_id"] == c) for c in conds},
               "outcomes": {c: {o: sum(1 for x in r["run_rows"] if x["condition_id"] == c and x["outcome"] == o)
                                for o in ("PASS", "FAIL")} for c in conds},
               "excluded_supplement_attempts": len(r["excluded"]), "excluded_by_reason": dict(sorted(reasons.items())),
               "medians": {c: {k: stats.get((c, k), {}).get("median") for k, _ in METRICS} for c in conds},
               "trustan_condition_summary": r["trustan_summary"],
               "netem_mean_packet_bytes_max": max((x["mean_packet_bytes"] for x in r["netem_rows"]
                                                   if isinstance(x["mean_packet_bytes"], (int, float))), default=None),
               "budgets_seconds": r["budgets"], "limitations": limitations,
               "inputs": {"plan_sha256": sha(a.plan), "supplement_parameters_sha256": sha(a.supplement_parameters),
                          "config_sha256": sha(a.config),
                          "supplement_attempt_map_sha256": sha(Path(a.supplement_attempts) / "attempt-map.json"),
                          "formal_attempt_map_sha256": sha(Path(a.formal_attempts) / "attempt-map.json"),
                          "batch_map_sha256": r["batch_maps"]},
               "code_sha256": {"supplement/s2_supplement_analysis.py": sha(Path(__file__)),
                               **{f: sha(ANALYSIS / f) for f in FROZEN_CODE}},
               "python": sys.version.split()[0], "third_party_modules_loaded": sorted(
                   m for m in ("numpy", "scipy", "matplotlib", "pandas") if m in sys.modules)}
    (out / "SUMMARY.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    readme = [
        "# S2 netem supplement analysis (X32-X34)", "", BANNER, "", f"**{OFFLOAD_NOTE}.**", "",
        f"Included: {len(r['sup'])} supplement runs (plan rows 401-415) and {len(r['ctl'])} control runs ({CONTROL}). "
        f"Excluded supplement attempts: {len(r['excluded'])} ({', '.join(f'{k} {v}' for k, v in sorted(reasons.items())) or 'none'}).", "",
        "| file | content |", "|---|---|",
        "| `included_runs.csv` | the selected runs |",
        "| `excluded_attempts.csv` | every other attempt of the supplement root (pilots, n1 INCOMPLETE pilot 42, ...) |",
        "| `metrics_per_run.csv` | section 7 values per run (frozen trustan; 13.20 definitions for isolation, reassignment, BLAKE3) |",
        "| `metrics_by_condition.csv` | median, Q1, Q3 (inclusive quartiles), min, max per condition |",
        "| `cpu_per_run_role.csv`, `cpu_by_condition_role.csv` | CPU seconds per role (cgroup counters; Coordinator lower bound) |",
        "| `isolation_per_agent.csv` | isolation status per malicious or quarantined agent |",
        "| `comparison_vs_B01.csv`, `COMPARISON.md` | side by side with B01, no tests |",
        "| `netem_evidence_per_run.csv`, `netem_evidence_by_condition.csv` | mean packet length, mirred, netem drops, connect times |",
        "| `memory_peak_per_run_role.csv`, `memory_peak_by_condition_role.csv` | memory peaks (supplement runs only), median and max |",
        "| `SUMMARY.json` | counts, medians, the frozen trustan condition summaries, limitations, input and code SHA-256 |",
        "| `SHA256SUMS` | SHA-256 of every other file |", "", "## Limitations", ""] + [f"- {x}" for x in limitations]
    (out / "README.md").write_text("\n".join(readme) + "\n", encoding="utf-8")
    files = sorted(p for p in out.iterdir() if p.is_file() and p.name != "SHA256SUMS")
    (out / "SHA256SUMS").write_text("".join(f"{sha(p)}  {p.name}\n" for p in files), encoding="utf-8")


def main(argv=None):
    p = argparse.ArgumentParser(description=BANNER)
    p.add_argument("--supplement-attempts", required=True)
    p.add_argument("--formal-attempts", required=True)
    p.add_argument("--plan", required=True)
    p.add_argument("--supplement-parameters", required=True)
    p.add_argument("--config", default=str(ANALYSIS / "hypotheses-s2.json"))
    p.add_argument("--out", required=True)
    a = p.parse_args(argv)
    out = Path(a.out)
    if out.exists():
        print("refusing: output directory exists: " + str(out), file=sys.stderr)
        return 2
    try:
        result = analyse(a)
    except Refused as e:
        print("SUPPLEMENT_ANALYSIS_REFUSED (nothing written):\n  " + str(e), file=sys.stderr)
        return 3
    except (S2AnalysisError, EvidenceError) as e:
        print("SUPPLEMENT_ANALYSIS_STOPPED by a frozen consistency check (nothing written): " + str(e), file=sys.stderr)
        return 4
    write_outputs(out, a, result)
    print("SUPPLEMENT_ANALYSIS_DONE", out, "supplement", len(result["sup"]), "control", len(result["ctl"]),
          "excluded", len(result["excluded"]), "SHA256SUMS", sha(out / "SHA256SUMS"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
