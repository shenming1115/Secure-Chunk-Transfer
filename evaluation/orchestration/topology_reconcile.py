"""S2 supplement, CP1 topology (lock record 13.21-T): offline/manual
validation of one topology batch -> outer run eligibility only. Mirrors
sg_reconcile.reconcile for the topology kinds (no SG batch; the batch
receipts are local on DC). Never launches a run, never edits run.json,
events or checkpoints.

A run of the batch is VERIFIED only when:
  * the batch is sealed: batch-start.json and batch-end.json of this batch
    ID, its ufw rules removed and user.rules back at the baseline recorded at
    batch start, and the run's request pins this batch-start.json (SHA-256);
  * the clock evidence pinned by the run's profile (clock.evidence_sha256) is
    a clock-bound-v1 artifact whose hosts include DC and CP2222 and whose
    validity covers the whole batch (the review's CP2222 clock coverage);
  * the run is sealed (run.json SHA-256 = orchestration raw SHA-256, end
    time present), cleanup complete (or the fix5 terminal-INCOMPLETE case of
    sg_reconcile), and lies inside the batch interval widened by the clock
    bound;
  * its topology validity record is effective (route criterion before and
    after, no NATS permission violation, CP2222 probe criteria, CP2222
    evidence collected); a non-effective record makes it effective INCOMPLETE.
An abnormal guard stop marks every run overlapping [last healthy, end] as
affected (effective INCOMPLETE). Anything unverifiable -> PENDING, export
not permitted, batch STOP marker.

usage (DC, root):
  python3 topology_reconcile.py reconcile --attempt-parent /root/capstone-demo/s2/attempts-topology
          --batch-id fl2tp... --batch-dir DIR --clock-evidence FILE
  python3 topology_reconcile.py budget-proposal --pilot-dir D1 ... --pilot-dir D6
"""
import argparse
import datetime
import json
import math
import os
import re
import sys
from pathlib import Path

from dc_support import *  # noqa: F401,F403  parse_utc, validate_run_json, common helpers
import topology_support as T

BASE = Path(__file__).resolve().parent


def verify_delivery():
    import s2_support
    s2_support.verify_s2_delivery(BASE)


def finite_bound(clock):
    v = clock.get("uncertainty_seconds")
    need(type(v) in (int, float) and math.isfinite(v) and v >= 0, "clock bound unknown/nonfinite")
    need(re.fullmatch("[a-f0-9]{64}", clock.get("evidence_sha256") or "") is not None, "clock evidence SHA absent")
    return float(v)


def clock_proof(path, clock, start, end):
    """The review's CP2222 clock coverage: one clock-bound-v1 artifact for
    DC and CP2222 covering the batch."""
    need(path and sha(trusted_file(path)) == clock["evidence_sha256"], "clock evidence missing or not the profile's")
    data = read_json(path)
    need(data.get("schema") == "clock-bound-v1", "clock evidence schema mismatch")
    need({"DC", "CP2222"} <= set(data.get("hosts", [])), "clock evidence does not cover hosts DC and CP2222")
    need(data["uncertainty_seconds"] == clock["uncertainty_seconds"], "clock bound/evidence mismatch")
    need(parse_utc(data["valid_from_utc"]) <= start and parse_utc(data["valid_to_utc"]) >= end,
         "clock evidence does not cover the batch interval")
    return data


def batch_proof(batch_dir, batch_id):
    root = private_dir(batch_dir)
    start, end = read_json(root / "batch-start.json"), read_json(root / "batch-end.json")
    need(start.get("schema") == "topology-batch-start-v1" and start.get("batch_id") == batch_id, "batch-start receipt mismatch")
    need(end.get("schema") == "topology-batch-end-v1" and end.get("batch_id") == batch_id, "batch-end receipt mismatch")
    need(end.get("ufw") in ("OWN_RULES_REMOVED", "OWN_RULES_ABSENT_VERIFIED")
         and end.get("ufw_user_rules_sha256") == start["ufw_baseline_sha256"], "ufw not restored to the batch baseline")
    need(end.get("batch_start_json_sha256") == sha(root / "batch-start.json"), "batch-start changed after the batch")
    need(end.get("guard_jsonl_sha256") is None or end["guard_jsonl_sha256"] == sha(root / "guard.jsonl"), "guard log changed")
    stop = end["guard_stop"]
    a, b = parse_utc(start["utc"]), parse_utc(end["ended_utc"])
    interval = None
    if stop.get("abnormal") or end.get("errors"):
        lo = parse_utc(stop["last_healthy_utc"]) if stop.get("last_healthy_utc") else a
        interval = (lo, b)
    return {"start": a, "end": b, "interval": interval, "clock": start["clock"],
            "start_sha256": sha(root / "batch-start.json"), "end_sha256": sha(root / "batch-end.json"),
            "health": end["analysis_health"], "errors": end.get("errors", [])}


def reconcile(args):
    parent = private_dir(args.attempt_parent)
    need(parent.name == T.ATTEMPT_PARENT_NAME, "topology runs live only under " + T.ATTEMPT_PARENT_NAME)
    matched = []
    for root in sorted(parent.iterdir()):  # evidence mapping only
        if root.is_dir() and (root / "request.json").exists():
            req = read_json(root / "request.json")
            if req.get("schema") == "dc-single-request-v1" and req.get("sg_batch_id") == args.batch_id:
                private_dir(root)
                need(req["kind"] in T.KINDS, "a non-topology run maps to a topology batch")
                need(req["run_id"] == root.name and req["run_dir"] == str(root), "foreign run directory identity")
                matched.append((root, req))
    need(matched, "no own run requests for this batch")
    proof, pending = None, ""
    try:
        proof = batch_proof(args.batch_dir, args.batch_id)
        bound = finite_bound(proof["clock"])
        clock_proof(args.clock_evidence, proof["clock"], proof["start"] - datetime.timedelta(seconds=bound),
                    proof["end"] + datetime.timedelta(seconds=bound))
    except Exception as e:
        pending = "PENDING_TOPOLOGY_BATCH_VERIFICATION:" + str(e)
        failure(parent, "topology_reconcile.verify", "topology batch receipts/clock", 20, pending)
    result = {"schema": "topology-batch-run-map-v1", "batch_id": args.batch_id, "created_utc": utc(),
              "status": "PENDING" if pending else "VERIFIED", "pending_reason": pending,
              "batch_start_sha256": proof["start_sha256"] if proof else "", "batch_end_sha256": proof["end_sha256"] if proof else "",
              "runs": [], "export_permitted": not bool(pending)}
    for root, req in matched:
        raw = read_json(root / "run.json") if (root / "run.json").exists() else None
        outer = read_json(root / "orchestration.json") if (root / "orchestration.json").exists() else {
            "schema": "dc-orchestration-v1", "run_id": req["run_id"], "planned_run_id": req["planned_run_id"],
            "kind": req["kind"], "clock": req["clock"], "start_utc": req["created_utc"], "end_utc": None}
        affected, reason, state, validity = False, pending, "PENDING" if pending else "VERIFIED", None
        if not pending:
            try:
                need(req["sg_start_sha256"] == proof["start_sha256"], "run does not pin this batch-start.json")
                need(raw is not None and outer.get("end_utc") is not None, "run lacks sealed end time")
                validate_run_json(raw)
                need(sha(root / "run.json") == outer.get("raw_run_json_sha256"), "raw run evidence changed")
                need(outer["clock"] == proof["clock"], "run clock differs from the batch clock")
                cleanup_ok = outer.get("cleanup_complete") is True and not outer.get("finalizer_reason")
                if not cleanup_ok:
                    need(raw["outcome"] == "INCOMPLETE" and outer.get("effective_outcome") == "INCOMPLETE",
                         "DC cleanup/finalizer failed; never restore eligibility")
                    mine = parse_utc(req["created_utc"])
                    later = [r["run_id"] for o, r in matched if o != root and parse_utc(r["created_utc"]) >= mine]
                    need(not later, "DC cleanup/finalizer failed and later runs exist in batch: " + ",".join(later))
                a, b = parse_utc(outer["start_utc"]), parse_utc(outer["end_utc"])
                expand = datetime.timedelta(seconds=2 * finite_bound(outer["clock"]))
                need(proof["start"] - expand <= a <= b <= proof["end"] + expand, "run outside the batch interval")
                if proof["interval"]:
                    affected = a <= proof["interval"][1] + expand and b >= proof["interval"][0] - expand
                    if affected:
                        reason = "TOPOLOGY_GUARD_ANOMALY_CONSERVATIVE_INTERVAL_OVERLAP"
                if raw["outcome"] in ("PASS", "FAIL"):
                    validity = read_json(root / "topology-validity.json")
                    need(validity.get("schema") == T.VALIDITY_SCHEMA, "topology validity record schema mismatch")
                    if not validity["effective"]:
                        affected, reason = True, "TOPOLOGY_VALIDITY_NOT_EFFECTIVE:" + ",".join(
                            k for k, v in validity["criteria"].items() if not v)
                if not cleanup_ok:
                    state = "TERMINAL_INCOMPLETE_DC_CLEANUP_FAILED"
                    reason = "DC cleanup/finalizer failed on last run of batch; never analysis-eligible"
            except Exception as e:
                state, reason = "PENDING", "PENDING_RUN_OR_CLOCK_VERIFICATION:" + str(e)
                result["export_permitted"] = False
        effective = ("INCOMPLETE" if affected or outer.get("effective_outcome") == "INCOMPLETE"
                     else (raw["outcome"] if raw else None))
        eligible = state == "VERIFIED" and not affected and effective in ("PASS", "FAIL") and req["kind"] == T.KIND
        outer.update(batch_validation=state, analysis_eligible=eligible, effective_outcome=effective,
                     topology_guard_affected=affected, batch_validation_reason=reason,
                     topology_batch_end_sha256=proof["end_sha256"] if proof else "",
                     raw_run_json_sha256=outer.get("raw_run_json_sha256", sha(root / "run.json") if raw else None))
        write_json(root / "orchestration.json", outer, replace=(root / "orchestration.json").exists())
        result["runs"].append({"run_id": req["run_id"], "planned_run_id": req["planned_run_id"], "kind": req["kind"],
                               "directory": str(root), "validation": state, "raw_outcome": raw["outcome"] if raw else None,
                               "effective_outcome": effective, "analysis_eligible": eligible, "affected": affected,
                               "reason": reason, "validity_effective": validity["effective"] if validity else None,
                               "raw_run_json_sha256": outer["raw_run_json_sha256"]})
    result["affected_run_ids"] = [r["run_id"] for r in result["runs"] if r["affected"]]
    result["pending_run_ids"] = [r["run_id"] for r in result["runs"] if r["validation"] == "PENDING"]
    if result["pending_run_ids"]:
        result["status"] = "PENDING"
    if result["pending_run_ids"] or result["affected_run_ids"]:
        result["export_permitted"] = False
        write_json(parent / ("batch-stop-" + args.batch_id + ".json"),
                   {"utc": utc(), "batch_id": args.batch_id, "reason": "topology batch pending/affected run evidence",
                    "action": "STOP_DC_BATCH_MANUAL_REVIEW"}, replace=True)
    target = parent / ("batch-map-" + args.batch_id + ".json")
    need(not target.is_symlink(), "batch mapping symlink")
    write_json(target, result, replace=target.exists())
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
                        attempt.update(batch_validation=info["validation"], effective_outcome=info["effective_outcome"],
                                       analysis_eligible=info["analysis_eligible"])
                selected = by_id.get(item["selected_attempt"])
                if selected and selected["affected"]:
                    item["invalidated_selected_attempt"] = item["selected_attempt"]
                    item["selected_attempt"] = None
            write_json(map_path, mapping, replace=True)
        finally:
            os.close(fd)
    print("TOPOLOGY_BATCH_MAP", target, sha(target), "export_permitted", result["export_permitted"])
    return 20 if result["pending_run_ids"] or result["affected_run_ids"] else 0


def budget_proposal(paths):
    """Review decision 7: one combined budget class for T01 and T02 from the
    six topology pilots (three each), pre-registered rule
    ceil(max completion x 3 / 10) x 10, each pilot PASS, VERIFIED, cleanup
    complete and topology-valid."""
    need(len(paths) == 6, "six topology pilots required (63-68)")
    observed, seen, conditions = [], set(), []
    for path in paths:
        root = private_dir(path)
        req, raw, outer = read_json(root / "request.json"), read_json(root / "run.json"), read_json(root / "orchestration.json")
        s2 = req["s2"]
        need(req["kind"] == T.PILOT_KIND and s2["pilot_class"] == T.TOPOLOGY_PILOT_CLASS, "not a registered topology pilot")
        need(root.parent.name == T.ATTEMPT_PARENT_NAME, "topology pilot outside " + T.ATTEMPT_PARENT_NAME)
        need(req["row"] == T.pilot_row(req["row"]["repetition"], s2["pilot_index"]), "pilot row differs from its registration")
        need(s2["pilot_index"] not in seen, "duplicate topology pilot")
        seen.add(s2["pilot_index"])
        validate_run_json(raw)
        need(sha(root / "run.json") == outer["raw_run_json_sha256"], "pilot raw metadata changed")
        need(raw["outcome"] == "PASS" and outer["batch_validation"] == "VERIFIED" and outer["effective_outcome"] == "PASS"
             and outer["cleanup_complete"] is True and not outer.get("topology_guard_affected"),
             "incomplete/timeout/FAIL pilot cannot bound completion")
        validity = read_json(root / "topology-validity.json")
        need(validity.get("schema") == T.VALIDITY_SCHEMA and validity["effective"] is True, "topology pilot not valid")
        rows = [json.loads(x) for x in (root / "events.jsonl").read_text().splitlines()]
        first = next((parse_utc(x["timestamp"]) for x in rows if x["type"] == "assignment"), None)
        final = next((parse_utc(x["timestamp"]) for x in rows if x["type"] == "final" and x.get("status") == "verified"), None)
        need(first is not None and final is not None and final >= first, "pilot completion evidence missing")
        observed.append((final - first).total_seconds())
        conditions.append(req["row"]["condition_id"])
    need(sorted(seen) == list(range(63, 69)) and sorted(conditions) == ["T01"] * 3 + ["T02"] * 3,
         "exactly pilots 63-68 (three T01, three T02)")
    return {"schema": "s2-topology-budget-proposal-v1", "budget_class": T.BUDGET_CLASS, "pilot_indices": sorted(seen),
            "samples": observed, "proposed_seconds": math.ceil(max(observed) * 3 / 10) * 10,
            "formula": "ceil(max(observed completion_seconds)*3/10)*10", "approved": False,
            "limitations": "Completion excludes startup; T01 and T02 share one class (review decision 7); reviewer approval required."}


def main():
    p = argparse.ArgumentParser()
    s = p.add_subparsers(dest="action", required=True)
    r = s.add_parser("reconcile")
    for name in ("attempt-parent", "batch-id", "batch-dir", "clock-evidence"):
        r.add_argument("--" + name, required=True)
    b = s.add_parser("budget-proposal")
    b.add_argument("--pilot-dir", action="append", required=True)
    a = p.parse_args()
    try:
        verify_delivery()
        if a.action == "reconcile":
            need(T.BATCH_ID.fullmatch(a.batch_id) is not None, "invalid topology batch ID")
            return reconcile(a)
        print(json.dumps(budget_proposal(a.pilot_dir), sort_keys=True))
        return 0
    except Exception as e:
        failure(None, "topology_reconcile." + a.action, "outer-only topology batch mapping", 20, str(e))
        return 20


if __name__ == "__main__":
    sys.exit(main())
