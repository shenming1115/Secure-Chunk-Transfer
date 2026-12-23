"""Offline/manual SG batch-return validation -> outer run eligibility only."""
import argparse
import datetime
import json
import math
import os
import sys
from pathlib import Path
from dc_support import *
import s2_support  # noqa: E402  S2 (pre-registration S2 v0.3)
import s2_supplement  # noqa: E402  S2 supplement (lock record 13.21)


def finite_bound(clock):
    v = clock.get("uncertainty_seconds")
    need(type(v) in (int, float) and math.isfinite(v) and v >= 0, "clock bound unknown/nonfinite")
    need(re.fullmatch("[a-f0-9]{64}", clock.get("evidence_sha256") or ""), "clock evidence SHA absent")
    return float(v)


def clock_proof(path, clock, host, start, end):
    need(path and sha(trusted_file(path)) == clock["evidence_sha256"], "manual clock artifact missing/mismatch")
    data = read_json(path)
    need(data.get("schema") == "clock-bound-v1" and
         (data.get("host") == host or host in data.get("hosts", [])),
         "clock artifact host/schema mismatch")
    need(data["uncertainty_seconds"] == clock["uncertainty_seconds"], "clock bound/evidence mismatch")
    need(parse_utc(data["valid_from_utc"]) <= start and parse_utc(data["valid_to_utc"]) >= end,
         "clock evidence does not cover batch interval")


def imported_batch(args, requests):
    need(args.sg_return_dir and args.sg_end_sha256, "SG evidence not manually returned")
    root = private_dir(args.sg_return_dir)
    need(sha(trusted_file(root / "batch-end.json")) == args.sg_end_sha256, "manual SG end receipt SHA mismatch")
    start, end = read_json(root / "batch-start.json"), read_json(root / "batch-end.json")
    need(start["batch_id"] == args.batch_id == end["batch_id"], "SG batch ID mismatch")
    need(start["schema"] == "sg-batch-start-v1" and end["schema"] == "sg-batch-end-v1", "SG receipt schema")
    for req in requests:
        need(sha(root / "batch-start.json") == req["sg_start_sha256"], "SG start receipt not original handoff")
        need(start["fixture"]["source_sha256"] == req["fixture"]["source_sha256"],
             "returned fixture identity mismatch")
        need(start["profile_sha256"] == req["profile_sha256"], "SG/DC reviewed profile changed")
    file_fields = {"guard_log_sha256": "guard.jsonl", "guard_metrics_sha256": "guard-metrics.jsonl",
                   "guard_service_log_sha256": "guard-service.log", "sender_log_sha256": "sender.log",
                   "throttle_delta_sha256": "sender-throttle-delta.json"}
    for field, member in file_fields.items():
        need(re.fullmatch("[a-f0-9]{64}", end.get(field, "")) is not None
             and sha(trusted_file(root / member)) == end[field], "SG integrity/missing artifact:" + member)
    t0, t1 = parse_utc(start["utc"]), parse_utc(end["ended_utc"])
    need(t1 >= t0, "SG end precedes start")
    sg_bound = finite_bound(start["clock"])
    need(end["clock"] == start["clock"], "SG clock evidence changed")
    clock_proof(args.sg_clock_evidence, start["clock"], "SG", t0, t1)
    health = []
    for line in (root / "guard.jsonl").read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        if row.get("kind") == "healthy":
            need(row["bird_row"] == start["bird_row"] and "Established" in row["bird_row"],
                 "BIRD healthy row/session-since mismatch")
            need(type(row["mem_available_kib"]) is int and "psi_avg10" in row, "health summary missing")
            health.append(parse_utc(row["utc"]))
    metrics = [json.loads(line) for line in (root / "guard-metrics.jsonl").read_text(encoding="utf-8").splitlines()]
    need(health and metrics and len(health) == len(metrics), "healthy/metric coverage incomplete")
    profile = read_json(root / "profile.json")
    need(sha(root / "profile.json") == start["profile_sha256"], "returned profile byte SHA")
    max_gap = profile["guard"]["max_sample_gap_seconds"]
    need(type(max_gap) in (int, float) and math.isfinite(max_gap) and max_gap > 0, "gap bound missing")
    prior = None
    for index, row in enumerate(metrics):
        need(parse_utc(row["utc"]) == health[index] and type(row["monotonic"]) in (int, float),
             "health/metrics timeline mismatch")
        need({"nr_throttled", "throttled_usec"} <= set(row["cpu_stat"])
             and {"oom", "oom_kill"} <= set(row["memory_events"]) and "host_oom_kill" in row,
             "required CPU/OOM metric absent")
        need(math.isfinite(row["monotonic"]), "nonfinite monotonic metric")
        need(all(type(row[family][key]) is int and row[family][key] >= 0
                 for family, keys in (("cpu_stat", ("nr_throttled", "throttled_usec")),
                                      ("memory_events", ("oom", "oom_kill"))) for key in keys)
             and type(row["host_oom_kill"]) is int and row["host_oom_kill"] >= 0,
             "CPU/OOM metric integer format")
        if prior:
            need(0 < row["monotonic"] - prior["monotonic"] <= max_gap, "guard missing/late metric segment")
            need(health[index] >= health[index-1], "SG clock reversal")
            need(all(row["cpu_stat"][k] >= prior["cpu_stat"][k]
                     for k in ("nr_throttled", "throttled_usec")), "CPU counters reset")
        prior = row
    stop = read_json(root / "guard-stop.txt")
    need(stop["schema"] == "sg-guard-stop-v1" and end.get("guard_stop") == stop, "guard stop receipt mismatch")
    need(type(stop["abnormal"]) is bool, "guard abnormal flag type")
    reason = str(stop["reason"])
    need("clock" not in reason.lower(), "clock fault makes absolute interval mapping untrusted")
    need(end["analysis_health"] in ("BOUNDED_GUARD_COMPLETE", "NEEDS_INTERVAL_RECONCILIATION")
         and end["bird_row"] == start["bird_row"], "guard early death/end health unknown")
    stop_time = parse_utc(stop["utc"])
    need(t0 <= stop_time <= t1, "guard stop time outside batch")
    need(t0 <= health[0] and health[-1] <= stop_time
         and (health[0]-t0).total_seconds() <= max_gap + sg_bound
         and (stop_time-health[-1]).total_seconds() <= max_gap + sg_bound,
         "uncovered start/end guard gap")
    delta = read_json(root / "sender-throttle-delta.json")
    need({"nr_throttled", "throttled_usec"} <= set(delta["delta"])
         and all(type(delta["delta"][k]) is int and delta["delta"][k] >= 0
                 for k in ("nr_throttled", "throttled_usec")), "Sender end CPU evidence unknown")
    interval = None
    if stop["abnormal"]:
        need(stop["last_healthy_utc"] is not None, "early death lacks last healthy anchor")
        last = parse_utc(stop["last_healthy_utc"])
        need(last in health, "last healthy marker not in verified log")
        interval = (last, t1)  # Conservatively include teardown after anomaly.
    else:
        need(end["service_result"] == "success" and stop["reason"] in ("manual_stop", "lifetime_expired"),
             "unexplained exit cannot be healthy")
    return {"start": t0, "end": t1, "bound": sg_bound, "max_gap": float(max_gap),
            "interval": interval, "end_sha256": args.sg_end_sha256,
            "guard_sha256": end["guard_log_sha256"], "metrics_sha256": end["guard_metrics_sha256"]}


# S2 (review 2026-11-09, s2f-d2): a sealed SG batch whose evidence cannot be
# verified. Only with an explicit reviewed approval, and only when the returned
# receipts are the original handoff and the sealed end receipt, every run of the
# batch is mapped to effective INCOMPLETE (never analysis-eligible) so that it is
# retried like any INCOMPLETE run; raw run.json stays unchanged.
UNVERIFIABLE = "SG_BATCH_UNVERIFIABLE_SEALED"


def sealed_receipts(args, requests):
    """Identity of a sealed SG batch that failed verification: the end receipt is
    the sealed one (--sg-end-sha256), start and end name this batch, the start
    receipt is the original handoff of every run, fixture and profile match, and
    the SG clock evidence covers start .. ended_utc. Any failure refuses the
    unverifiable mapping (the batch then stays PENDING)."""
    need(args.sg_return_dir and args.sg_end_sha256, "SG evidence not manually returned")
    root = private_dir(args.sg_return_dir)
    need(sha(trusted_file(root / "batch-end.json")) == args.sg_end_sha256, "manual SG end receipt SHA mismatch")
    start, end = read_json(root / "batch-start.json"), read_json(root / "batch-end.json")
    need(start["batch_id"] == args.batch_id == end["batch_id"], "SG batch ID mismatch")
    need(start["schema"] == "sg-batch-start-v1" and end["schema"] == "sg-batch-end-v1", "SG receipt schema")
    for req in requests:
        need(sha(root / "batch-start.json") == req["sg_start_sha256"], "SG start receipt not original handoff")
        need(start["fixture"]["source_sha256"] == req["fixture"]["source_sha256"], "returned fixture identity mismatch")
        need(start["profile_sha256"] == req["profile_sha256"], "SG/DC reviewed profile changed")
    need(end["clock"] == start["clock"], "SG clock evidence changed")
    clock_proof(args.sg_clock_evidence, start["clock"], "SG", parse_utc(start["utc"]), parse_utc(end["ended_utc"]))
    return {"end_sha256": args.sg_end_sha256, "start_sha256": sha(root / "batch-start.json")}


def archive_bytes(src, dst):
    """Byte copy of a superseded record; never overwrites (an existing copy must be identical)."""
    data = Path(src).read_bytes()
    if Path(dst).exists():
        need(sha(dst) == hashlib.sha256(data).hexdigest(), "archived record differs")
        return
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def reconcile(args):
    parent = private_dir(args.attempt_parent)
    matched = []
    for root in parent.iterdir():  # Evidence mapping only. NEVER launches a run or loops a plan.
        if root.is_dir() and (root / "request.json").exists():
            req = read_json(root / "request.json")
            if req.get("schema") == "dc-single-request-v1" and req.get("sg_batch_id") == args.batch_id:
                private_dir(root)
                need(req["run_id"] == root.name and req["run_dir"] == str(root), "foreign run directory identity")
                matched.append((root, req))
    need(matched, "no own run requests for this batch")
    target = parent / ("batch-map-" + args.batch_id + ".json")
    approval = getattr(args, "sealed_unverifiable_approval", None)
    if approval is None and target.exists() and not target.is_symlink():
        need(read_json(target).get("status") != UNVERIFIABLE,
             "batch already mapped " + UNVERIFIABLE + "; rerun only with --sealed-unverifiable-approval")
    proof, pending = None, ""
    try:
        proof = imported_batch(args, [r for _, r in matched])
    except Exception as e:
        pending = "PENDING_SG_BATCH_VERIFICATION:" + str(e)
        failure(parent, "sg_reconcile.verify", "manual returned SG evidence/clock integrity", 20, pending)
    unverifiable = None
    if approval is not None:
        need(approval.strip() != "", "--sealed-unverifiable-approval needs the reviewer's approval text")
        need(pending, "the SG batch verifies; the unverifiable mapping applies only to PENDING_SG_BATCH_VERIFICATION")
        unverifiable = sealed_receipts(args, [r for _, r in matched])  # refuses before any record is written
    result = {"schema": "sg-batch-run-map-v1", "batch_id": args.batch_id, "created_utc": utc(),
              "status": "PENDING" if pending else "VERIFIED", "pending_reason": pending,
              "sg_end_sha256": args.sg_end_sha256 or "", "runs": [], "export_permitted": not bool(pending)}
    for root, req in matched:
        raw = read_json(root / "run.json") if (root / "run.json").exists() else None
        outer = read_json(root / "orchestration.json") if (root / "orchestration.json").exists() else {
            "schema": "dc-orchestration-v1", "run_id": req["run_id"], "planned_run_id": req["planned_run_id"],
            "batch_id": req["sg_batch_id"], "kind": req["kind"], "clock": req["clock"],
            "start_utc": req["created_utc"], "end_utc": None}
        affected, reason = False, pending
        state = "PENDING" if pending else "VERIFIED"
        prior = {k: outer.get(k) for k in ("batch_validation", "effective_outcome", "analysis_eligible")}
        if unverifiable:
            state, reason = UNVERIFIABLE, "sg_batch_unverifiable:" + pending
        if not pending:
            try:
                need(raw is not None and outer.get("end_utc") is not None, "run lacks sealed end time")
                validate_run_json(raw)
                need(sha(root / "run.json") == outer.get("raw_run_json_sha256"), "raw run evidence changed")
                cleanup_ok = outer.get("cleanup_complete") is True and not outer.get("finalizer_reason")
                # fix5: a cleanup-failed run may be closed as terminal INCOMPLETE only when it is
                # raw+effective INCOMPLETE and no other run of this batch started at/after it.
                if not cleanup_ok:
                    need(raw["outcome"] == "INCOMPLETE" and outer.get("effective_outcome") == "INCOMPLETE",
                         "DC cleanup/finalizer failed; never restore eligibility")
                    mine = parse_utc(req["created_utc"])
                    later = [r["run_id"] for o, r in matched if o != root and parse_utc(r["created_utc"]) >= mine]
                    need(not later, "DC cleanup/finalizer failed and later runs exist in batch: " + ",".join(later))
                a, b = parse_utc(outer["start_utc"]), parse_utc(outer["end_utc"])
                dc_bound = finite_bound(outer["clock"])
                clock_proof(args.dc_clock_evidence, outer["clock"], "DC", a, b)
                expand = proof["bound"] + dc_bound + proof["max_gap"]
                need(proof["start"] - datetime.timedelta(seconds=expand) <= a <= b
                     <= proof["end"] + datetime.timedelta(seconds=expand), "run outside batch coverage")
                if proof["interval"]:
                    lo = proof["interval"][0] - datetime.timedelta(seconds=expand)
                    hi = proof["interval"][1] + datetime.timedelta(seconds=expand)
                    affected = a <= hi and b >= lo
                    if affected:
                        reason = "SG_GUARD_ANOMALY_CONSERVATIVE_INTERVAL_OVERLAP"
                if not cleanup_ok:
                    state = "TERMINAL_INCOMPLETE_DC_CLEANUP_FAILED"
                    reason = "DC cleanup/finalizer failed on last run of batch; never analysis-eligible"
            except Exception as e:
                state, reason = "PENDING", "PENDING_RUN_OR_CLOCK_VERIFICATION:" + str(e)
                result["export_permitted"] = False
        effective = ("INCOMPLETE" if affected or unverifiable or outer.get("effective_outcome") == "INCOMPLETE"
                     else (raw["outcome"] if raw else None))
        eligible = state == "VERIFIED" and not affected and effective in ("PASS", "FAIL") and req["kind"] in ("s2", "s2-supplement")
        outer.update(batch_validation=state, analysis_eligible=eligible,
                     effective_outcome=effective, sg_guard_affected=affected,
                     batch_validation_reason=reason, sg_end_sha256=args.sg_end_sha256 or "",
                     raw_run_json_sha256=outer.get("raw_run_json_sha256", sha(root / "run.json") if raw else None))
        if unverifiable:
            outer.update(sg_batch_unverifiable=True, sg_batch_unverifiable_approval=approval)
        # Mutable outer status only; native events/checkpoint and raw23-field run.json never edited.
        write_json(root / "orchestration.json", outer, replace=(root / "orchestration.json").exists())
        entry = {"run_id": req["run_id"], "planned_run_id": req["planned_run_id"],
                 "kind": req["kind"], "directory": str(root), "validation": state,
                 "raw_outcome": raw["outcome"] if raw else None, "effective_outcome": effective,
                 "analysis_eligible": eligible, "affected": affected, "reason": reason,
                 "raw_run_json_sha256": outer["raw_run_json_sha256"]}
        if unverifiable:
            entry.update(unverifiable=True, prior_outer=prior)
        result["runs"].append(entry)
    result["affected_run_ids"] = [r["run_id"] for r in result["runs"] if r["affected"]]
    result["pending_run_ids"] = [r["run_id"] for r in result["runs"] if r["validation"] == "PENDING"]
    if result["pending_run_ids"]:
        result["status"] = "PENDING"
    if result["pending_run_ids"] or result["affected_run_ids"]:
        result["export_permitted"] = False
        write_json(parent / ("batch-stop-" + args.batch_id + ".json"),
                   {"utc": utc(), "batch_id": args.batch_id,
                    "reason": "SG batch pending/affected run evidence",
                    "action": "STOP_DC_BATCH_MANUAL_REVIEW"}, replace=True)
    archived = None
    if unverifiable:
        result.update(status=UNVERIFIABLE, export_permitted=False, sealed_unverifiable_approval=approval,
                      sealed_receipts=unverifiable, unverifiable_run_ids=[r["run_id"] for r in result["runs"]])
        stop_marker = parent / ("batch-stop-" + args.batch_id + ".json")
        if not stop_marker.exists():  # an existing stop marker is kept as it is
            write_json(stop_marker, {"utc": utc(), "batch_id": args.batch_id, "reason": UNVERIFIABLE,
                                     "action": "STOP_DC_BATCH_MANUAL_REVIEW"})
        if target.exists():
            need(not target.is_symlink(), "batch mapping symlink")
            prior_sha = sha(target)
            archived = parent / ("batch-map-" + args.batch_id + ".superseded-" + prior_sha[:16] + ".json")
            archive_bytes(target, archived)
            result["superseded_batch_map"] = {"file": archived.name, "sha256": prior_sha}
    need(not (parent / ("batch-map-" + args.batch_id + ".json")).is_symlink(), "batch mapping symlink")
    write_json(target, result, replace=target.exists())
    if unverifiable:
        append_json(parent / "reconcile-ledger.jsonl",
                    {"utc": utc(), "action": UNVERIFIABLE, "batch_id": args.batch_id, "approval": approval,
                     "pending_reason": pending, "sg_end_sha256": args.sg_end_sha256,
                     "superseded_batch_map": result.get("superseded_batch_map"),
                     "batch_map_sha256": sha(target),
                     "runs": [{"run_id": r["run_id"], "raw_outcome": r["raw_outcome"], "prior_outer": r["prior_outer"],
                               "effective_outcome": r["effective_outcome"]} for r in result["runs"]]})
    # Clear only provisional selected attempts invalidated by this reviewed outer mapping.
    map_path = parent / "attempt-map.json"
    if map_path.exists():
        import fcntl
        fd = os.open(parent / "attempt-map.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            mapping = read_json(map_path)
            need(mapping["schema"] == "formal-attempt-map-v1", "foreign mapping")
            by_id = {r["run_id"]: r for r in result["runs"]}
            for item in mapping["planned"].values():
                for attempt in item["attempts"]:
                    info = by_id.get(attempt["run_id"])
                    if info:
                        attempt["batch_validation"] = info["validation"]
                        attempt["effective_outcome"] = info["effective_outcome"]
                        attempt["analysis_eligible"] = info["analysis_eligible"]
                selected = by_id.get(item["selected_attempt"])
                if selected and (selected["affected"] or selected.get("unverifiable")):
                    item["invalidated_selected_attempt"] = item["selected_attempt"]
                    item["selected_attempt"] = None
            write_json(map_path, mapping, replace=True)
        finally:
            os.close(fd)
    print("SG_BATCH_MAP", target, sha(target), "export_permitted", result["export_permitted"])
    if unverifiable:
        print(UNVERIFIABLE, len(result["runs"]), "runs mapped to effective INCOMPLETE; superseded map",
              archived.name if archived else "none", flush=True)
        return 20
    return 20 if result["pending_run_ids"] or result["affected_run_ids"] else 0


def pilot_budget_proposal(paths):
    need(len(paths) == 6, "exact six pilot attempts required")
    observed, seen = [], set()
    for path in paths:
        root = private_dir(path)
        req, raw, outer = read_json(root / "request.json"), read_json(root / "run.json"), read_json(root / "orchestration.json")
        need(req["kind"] == "pilot" and req["row"]["seed"] in range(99000001, 99000007),
             "not registered plan-external pilot")
        need(req["row"]["seed"] not in seen, "duplicate pilot seed")
        condition = "C03" if req["row"]["seed"] <= 99000003 else "C08"
        rep = req["row"]["seed"] - (99000000 if condition == "C03" else 99000003)
        need(req["row"] == pilot_row(condition, rep), "pilot condition/config/seed mapping mismatch")
        seen.add(req["row"]["seed"])
        validate_run_json(raw)
        need(sha(root / "run.json") == outer["raw_run_json_sha256"], "pilot raw metadata changed")
        need(raw["outcome"] == "PASS" and outer["batch_validation"] == "VERIFIED"
             and outer["effective_outcome"] == "PASS" and outer["cleanup_complete"] is True
             and not outer.get("sg_guard_affected"), "incomplete/timeout/FAIL pilot cannot bound completion")
        rows = [json.loads(x) for x in (root / "events.jsonl").read_text().splitlines()]
        first = next((parse_utc(x["timestamp"]) for x in rows if x["type"] == "assignment"), None)
        final = next((parse_utc(x["timestamp"]) for x in rows if x["type"] == "final" and x.get("status") == "verified"), None)
        need(first is not None and final is not None and final >= first, "pilot completion evidence missing")
        observed.append((final-first).total_seconds())
    proposal = math.ceil(max(observed)*3/10)*10
    return {"schema": "pilot-budget-proposal-v1", "samples": observed, "proposed_seconds": proposal,
            "formula": "ceil(max(observed completion_seconds)*3/10)*10",
            "approved": False, "formal_profile_modified": False,
            "limitations": "Completion excludes startup; not a guaranteed tail bound; user approval required."}


# S2 budget classes and the pilot classes that bound them (pre-registration
# section 9): three pilots per class; HET from adaptive and static-round-robin
# pilots together (static-round-robin keeps the slow agent's chunks).
S2_BUDGET_PILOT_CLASSES = {"het": ("het", "het-static")}


def s2_pilot_budget_proposal(budget_class, paths):
    classes = S2_BUDGET_PILOT_CLASSES.get(budget_class, (budget_class,))
    need(len(paths) == 3 * len(classes), "three pilots per pilot class required")
    observed, seen, counts = [], set(), {}
    for path in paths:
        root = private_dir(path)
        req, raw, outer = read_json(root / "request.json"), read_json(root / "run.json"), read_json(root / "orchestration.json")
        s2 = req["s2"]
        need(req["kind"] == "s2-pilot" and s2["pilot_class"] in classes, "not a registered S2 pilot of this budget class")
        need(req["row"] == s2_support.pilot_row(s2["pilot_class"], req["row"]["repetition"], s2["pilot_index"], s2["het_rate_override"]),
             "S2 pilot row does not match its registered definition")
        need(req["row"]["seed"] not in seen, "duplicate pilot seed")
        seen.add(req["row"]["seed"])
        counts[s2["pilot_class"]] = counts.get(s2["pilot_class"], 0) + 1
        validate_run_json(raw)
        need(sha(root / "run.json") == outer["raw_run_json_sha256"], "pilot raw metadata changed")
        need(raw["outcome"] == "PASS" and outer["batch_validation"] == "VERIFIED"
             and outer["effective_outcome"] == "PASS" and outer["cleanup_complete"] is True
             and not outer.get("sg_guard_affected"), "incomplete/timeout/FAIL pilot cannot bound completion")
        rows = [json.loads(x) for x in (root / "events.jsonl").read_text().splitlines()]
        first = next((parse_utc(x["timestamp"]) for x in rows if x["type"] == "assignment"), None)
        final = next((parse_utc(x["timestamp"]) for x in rows if x["type"] == "final" and x.get("status") == "verified"), None)
        need(first is not None and final is not None and final >= first, "pilot completion evidence missing")
        observed.append((final-first).total_seconds())
    need(all(counts.get(c) == 3 for c in classes), "three pilots per pilot class required")
    if budget_class == "het":
        # HET budget pilots run at the lock appendix rate, all at the same rate.
        locked = s2_support.load_locked(Path(__file__).resolve().parent)
        rates = {read_json(private_dir(p) / "request.json")["s2"].get("het_rate_bytes_per_second") for p in paths}
        need(rates == {s2_support.het_rate(locked)}, "HET budget pilots must all use the lock appendix rate")
    return {"schema": "s2-pilot-budget-proposal-v1", "budget_class": budget_class, "pilot_classes": list(classes),
            "samples": observed, "proposed_seconds": math.ceil(max(observed)*3/10)*10,
            "formula": "ceil(max(observed completion_seconds)*3/10)*10", "approved": False,
            "limitations": "Completion excludes startup; not a guaranteed tail bound; reviewer approval required."}


def s2_supplement_budget_proposal(budget_class, paths):
    """S2 supplement (lock record 13.21): the same pre-registered rule as
    s2_pilot_budget_proposal for the netem pilot classes, over three
    s2-supplement-pilot attempts; each pilot must also be a valid netem run
    (netem-summary.json effective, cleared by the executor)."""
    need(budget_class in s2_supplement.IMPLEMENTED_BUDGET_CLASSES, "not a supplement budget class")
    need(len(paths) == 3, "three supplement pilots required")
    observed, seen = [], set()
    for path in paths:
        root = private_dir(path)
        req, raw, outer = read_json(root / "request.json"), read_json(root / "run.json"), read_json(root / "orchestration.json")
        s2 = req["s2"]
        need(req["kind"] == s2_supplement.PILOT_KIND and s2["pilot_class"] == budget_class,
             "not a registered supplement pilot of this budget class")
        need(root.parent.name == s2_supplement.ATTEMPT_PARENT_NAME, "supplement pilot outside " + s2_supplement.ATTEMPT_PARENT_NAME)
        need(req["row"] == s2_support.pilot_row(s2["pilot_class"], req["row"]["repetition"], s2["pilot_index"], None),
             "supplement pilot row does not match its registered definition")
        need(req["row"]["seed"] not in seen, "duplicate pilot seed")
        seen.add(req["row"]["seed"])
        validate_run_json(raw)
        need(sha(root / "run.json") == outer["raw_run_json_sha256"], "pilot raw metadata changed")
        need(raw["outcome"] == "PASS" and outer["batch_validation"] == "VERIFIED"
             and outer["effective_outcome"] == "PASS" and outer["cleanup_complete"] is True
             and not outer.get("sg_guard_affected"), "incomplete/timeout/FAIL pilot cannot bound completion")
        summary = read_json(root / "netem-summary.json")
        cleared = read_json(root / "netem-cleared.json")
        need(summary["effective"] is True and summary["profile"] == budget_class and cleared["by"] == "executor",
             "supplement pilot without a valid, executor-cleared netem")
        rows = [json.loads(x) for x in (root / "events.jsonl").read_text().splitlines()]
        first = next((parse_utc(x["timestamp"]) for x in rows if x["type"] == "assignment"), None)
        final = next((parse_utc(x["timestamp"]) for x in rows if x["type"] == "final" and x.get("status") == "verified"), None)
        need(first is not None and final is not None and final >= first, "pilot completion evidence missing")
        observed.append((final-first).total_seconds())
    return {"schema": "s2-supplement-budget-proposal-v1", "budget_class": budget_class, "pilot_classes": [budget_class],
            "samples": observed, "proposed_seconds": math.ceil(max(observed)*3/10)*10,
            "formula": "ceil(max(observed completion_seconds)*3/10)*10", "approved": False,
            "limitations": "Completion excludes startup and the netem apply; not a guaranteed tail bound; reviewer approval required."}


def p95_nearest_rank(values):
    ordered = sorted(values)
    return ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]


def het_calibration_sample(root):
    """One HET calibration pilot: the slow Agent's and the normal Agents'
    self-reported duration_ms of completed results, the slow Agent's
    Coordinator-side assignment-to-result seconds, and its lease timeouts.

    duration_ms comes from the Coordinator's result event: cmd/coordinator
    main.go emits Event{Type: "result", ..., DurationMS: result.DurationMS},
    the Agent's protocol.ChunkResult.DurationMS (json "duration_ms"); the
    event field is omitempty, so a missing value means 0. Review G1: every
    completed result must carry duration_ms > 0, else the pilot is an error."""
    raw = read_json(root / "run.json")
    slow = [a for a, truth in raw["ground_truth"].items() if truth == "slow_honest"]
    need(len(slow) == 1, "HET calibration pilot needs exactly one slow Agent")
    slow = slow[0]
    honest = {a for a, truth in raw["ground_truth"].items() if truth == "honest"}
    events = [json.loads(x) for x in (root / "events.jsonl").read_text(encoding="utf-8").splitlines()]
    assigned = {}
    for e in events:
        if e["type"] == "assignment":
            assigned.setdefault((e.get("chunk_index", 0), e.get("attempt", 0)), parse_utc(e["timestamp"]))
    slow_ms, normal_ms, slow_latency, timeouts = [], [], [], 0
    for e in events:
        agent = e.get("agent_id", "")
        if e["type"] == "timeout" and agent == slow:
            timeouts += 1
        if e["type"] != "result":
            continue
        if agent == slow:
            start = assigned.get((e.get("chunk_index", 0), e.get("attempt", 0)))
            need(start is not None, "result without its assignment event")
            slow_latency.append((parse_utc(e["timestamp"]) - start).total_seconds())
        if e.get("status") == "completed" and (agent == slow or agent in honest):
            duration = e.get("duration_ms")
            need(type(duration) is int and duration > 0,
                 f"completed result of {agent} chunk {e.get('chunk_index', 0)} without duration_ms > 0")
            (slow_ms if agent == slow else normal_ms).append(duration)
    need(slow_ms and normal_ms and slow_latency, "HET calibration pilot has no completed slow/normal results")
    return {"slow_duration_ms": slow_ms, "normal_duration_ms": normal_ms,
            "slow_assignment_to_result_seconds": slow_latency, "slow_lease_timeouts": timeouts}


def s2_het_rate_proposal(paths):
    """Pre-registered HET rule (section 9, S2-D11; reviews B9 and F1). Two
    calibration pilots per candidate rate, pooled. A rate is disqualified
    when either of its pilots is FAIL (including budget_exceeded); it is not
    rerun. A qualified rate is eligible when the slow Agent's
    assignment-to-result p95 is below 50 % of the 2 s HET lease and it has no
    lease timeout. Among eligible rates the one whose median slow / normal
    duration_ms is closest to 4 is proposed (ties: the higher rate); when no
    eligible rate reaches 4 this is the slowest eligible rate, and the
    achieved ratio is recorded. No eligible rate: HET is not executable (HET
    conditions are not run, H2b-prime is reported as not executed); no
    candidate is added after the lock."""
    need(len(paths) == 2 * len(s2_support.C.HET_CALIBRATION_RATES), "all HET calibration pilots required (two per candidate rate)")
    per_rate, failed, seen = {}, {}, set()
    for path in paths:
        root = private_dir(path)
        req, raw, outer = read_json(root / "request.json"), read_json(root / "run.json"), read_json(root / "orchestration.json")
        s2 = req["s2"]
        need(req["kind"] == "s2-pilot" and s2["pilot_class"] == "het-calibration", "not a HET calibration pilot")
        need(req["row"] == s2_support.pilot_row("het-calibration", req["row"]["repetition"], s2["pilot_index"], s2["het_rate_override"]),
             "HET calibration pilot does not match its registration")
        need(s2["het_rate_bytes_per_second"] == s2["het_rate_override"], "HET calibration rate not the one passed to the Agent")
        need(req["row"]["seed"] not in seen, "duplicate pilot seed")
        seen.add(req["row"]["seed"])
        validate_run_json(raw)
        need(sha(root / "run.json") == outer["raw_run_json_sha256"], "pilot raw metadata changed")
        need(outer["batch_validation"] == "VERIFIED" and outer["cleanup_complete"] is True and not outer.get("sg_guard_affected")
             and raw["outcome"] == outer["effective_outcome"] and raw["outcome"] in ("PASS", "FAIL"),
             "calibration pilot is not a verified PASS or FAIL (an INCOMPLETE attempt is retried under the normal rules)")
        rate = s2["het_rate_override"]
        per_rate.setdefault(rate, None)
        if raw["outcome"] == "FAIL":
            failed.setdefault(rate, []).append({"run_id": raw["run_id"], "failure_reason": raw["failure_reason"]})
            continue
        sample = het_calibration_sample(root)
        pooled = per_rate[rate] or {k: ([] if isinstance(v, list) else 0) for k, v in sample.items()}
        for k, v in sample.items():
            pooled[k] = pooled[k] + v
        per_rate[rate] = pooled
    need(sorted(per_rate) == sorted(s2_support.C.HET_CALIBRATION_RATES), "every candidate rate needs its two pilots")
    lease = s2_support.C.condition("K04")["lease_seconds"]
    table, best = choose_het_rate({r: v for r, v in per_rate.items() if r not in failed}, lease)
    table += [{"rate_bytes_per_second": r, "eligible": False, "disqualified": "calibration pilot FAIL", "failed_pilots": f}
              for r, f in sorted(failed.items(), reverse=True)]
    return {"schema": "s2-het-rate-proposal-v2", "lease_seconds": lease, "p95_limit_seconds": 0.5 * lease,
            "candidates": table, "het_executable": best is not None,
            "proposed_rate_bytes_per_second": best["rate_bytes_per_second"] if best else None,
            "proposed": best, "approved": False,
            "rule": "a rate with a FAIL calibration pilot is disqualified (not rerun); eligible: slow assignment-to-result p95 "
                    "(nearest rank) < 50% of lease and 0 slow lease timeouts; choose the eligible rate with median slow/normal "
                    "duration_ms closest to 4 (ties: higher rate), i.e. the slowest eligible rate when none reaches 4; "
                    "no eligible rate: HET not executable",
            "limitations": "Reviewer approval required; the approved values are written to S2-LOCKED-PARAMETERS.json."}


def choose_het_rate(per_rate, lease):
    """(table, best): the pre-registered selection over pooled samples per rate."""
    import statistics
    table = []
    for rate in sorted(per_rate, reverse=True):
        s = per_rate[rate]
        ratio = statistics.median(s["slow_duration_ms"]) / statistics.median(s["normal_duration_ms"])
        p95 = p95_nearest_rank(s["slow_assignment_to_result_seconds"])
        eligible = p95 < 0.5 * lease and s["slow_lease_timeouts"] == 0
        table.append({"rate_bytes_per_second": rate, "ratio_median_duration_ms": ratio,
                      "slow_assignment_to_result_p95_seconds": p95, "slow_lease_timeouts": s["slow_lease_timeouts"],
                      "slow_results": len(s["slow_assignment_to_result_seconds"]), "eligible": eligible})
    eligible = [t for t in table if t["eligible"]]
    best = min(eligible, key=lambda t: (abs(t["ratio_median_duration_ms"] - 4), -t["rate_bytes_per_second"])) if eligible else None
    return table, best


def main():
    p = argparse.ArgumentParser()
    s = p.add_subparsers(dest="action", required=True)
    r = s.add_parser("reconcile")
    r.add_argument("--attempt-parent", required=True)
    r.add_argument("--batch-id", required=True)
    r.add_argument("--sg-return-dir")
    r.add_argument("--sg-end-sha256")
    r.add_argument("--sg-clock-evidence")
    r.add_argument("--dc-clock-evidence")
    r.add_argument("--sealed-unverifiable-approval",
                   help="S2: reviewer's approval text; maps every run of a sealed but unverifiable SG batch to effective INCOMPLETE")
    b = s.add_parser("s2-pilot-budget-proposal")
    b.add_argument("--budget-class", required=True)
    b.add_argument("--pilot-dir", action="append", required=True)
    u = s.add_parser("s2-supplement-budget-proposal")
    u.add_argument("--budget-class", required=True)
    u.add_argument("--pilot-dir", action="append", required=True)
    h = s.add_parser("s2-het-rate-proposal")
    h.add_argument("--pilot-dir", action="append", required=True)
    a = p.parse_args()
    try:
        s2_support.verify_s2_delivery(Path(__file__).resolve().parent)
        if a.action == "reconcile":
            need(re.fullmatch(r"fl2sg[A-Za-z0-9]+", a.batch_id), "invalid batch ID")
            return reconcile(a)
        if a.action == "s2-supplement-budget-proposal":
            print(json.dumps(s2_supplement_budget_proposal(a.budget_class, a.pilot_dir), sort_keys=True))
            return 0
        if a.action == "s2-het-rate-proposal":
            print(json.dumps(s2_het_rate_proposal(a.pilot_dir), sort_keys=True))
            return 0
        print(json.dumps(s2_pilot_budget_proposal(a.budget_class, a.pilot_dir), sort_keys=True))
        return 0
    except Exception as e:
        failure(None, "sg_reconcile." + a.action, "outer-only batch evidence mapping", 20, str(e))
        return 20

if __name__ == "__main__":
    sys.exit(main())

