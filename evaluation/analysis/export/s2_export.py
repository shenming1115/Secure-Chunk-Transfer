#!/usr/bin/env python3
"""S2 analysis input export (review 2026-11-10; runs before the pre-registered
analysis, changes nothing in it).

The pre-registered analysis (analyze.py -> trustan.runs.discover_runs) treats
every directory below its input root that holds run.json or events.jsonl as one
run, and does not read attempt-map.json, orchestration.json eligibility or SG
batch maps (B-README.md:54: "never point it at the raw attempt root"). This tool
builds that input root: it copies, for every planned S2 row, only its selected
attempt, and only when

  * attempt-map.json (formal-attempt-map-v1) names it as selected_attempt of a
    non-pilot planned row, and its request.json has kind "s2", the same run_id
    and planned_run_id;
  * run.json outcome is PASS or FAIL and the outer orchestration.json has the
    same effective_outcome, analysis_eligible true, batch_validation VERIFIED
    and raw_run_json_sha256 equal to the SHA-256 of run.json;
  * the batch map of its SG batch has export_permitted true and lists the run
    VERIFIED, analysis-eligible, with the same effective outcome and run.json
    SHA-256;
  * run.json, events.jsonl, orchestration.json and request.json exist;

and when, over all selected attempts, every condition of the analysis
configuration has exactly expected_runs of them (the count the analysis itself
checks, pre-registration section 7.5). If any check fails, nothing is written
and the problems are printed (exit 3). Every other attempt directory is listed
with its reason in excluded_attempts.csv (pilots, superseded attempts including
raw INCOMPLETE ones, the SG_BATCH_UNVERIFIABLE_SEALED batch, ...).

Read-only towards the attempt root. The output directory must not exist. Run
files are copied unchanged (payload leftovers source.bin, received.bin and the
JetStream store nats-data are not copied; the analysis does not read them).

usage: python3 -I s2_export.py --attempts /root/capstone-demo/s2/attempts \\
           --config /root/capstone-demo/s2/analysis-prereg/analysis/hypotheses-s2.json --out NEW_DIR
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import shutil
import sys
from pathlib import Path

REQUIRED = ("run.json", "events.jsonl", "orchestration.json", "request.json")
SKIP = {"source.bin", "received.bin", "nats-data"}
UNVERIFIABLE = "SG_BATCH_UNVERIFIABLE_SEALED"


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def condition_of(run_id):
    parts = run_id.split("-")
    return parts[1] if len(parts) > 2 and parts[0] == "S2" and parts[1] != "PILOT" else None


def check_selected(attempts, planned, run_id, batch_maps):
    """Problems of one selected attempt (empty list when it may be exported)."""
    d = attempts / run_id
    missing = [f for f in REQUIRED if not (d / f).is_file()]
    if missing:
        return [f"{run_id}: missing {', '.join(missing)}"]
    try:
        req, raw, outer = read_json(d / "request.json"), read_json(d / "run.json"), read_json(d / "orchestration.json")
    except ValueError as e:
        return [f"{run_id}: unreadable JSON ({e})"]
    p = []
    if req.get("kind") != "s2" or req.get("run_id") != run_id or req.get("planned_run_id") != planned:
        p.append(f"{run_id}: request.json kind/run_id/planned_run_id mismatch")
    if raw.get("outcome") not in ("PASS", "FAIL"):
        p.append(f"{run_id}: run.json outcome {raw.get('outcome')!r} is not PASS/FAIL")
    if raw.get("run_id") != run_id:
        p.append(f"{run_id}: run.json run_id {raw.get('run_id')!r} differs")
    raw_sha = sha(d / "run.json")
    if outer.get("effective_outcome") != raw.get("outcome") or outer.get("analysis_eligible") is not True \
            or outer.get("batch_validation") != "VERIFIED" or outer.get("raw_run_json_sha256") != raw_sha:
        p.append(f"{run_id}: orchestration.json not VERIFIED/eligible/consistent (effective {outer.get('effective_outcome')!r}, "
                 f"eligible {outer.get('analysis_eligible')!r}, validation {outer.get('batch_validation')!r})")
    batch = req.get("sg_batch_id", "")
    if batch not in batch_maps:
        path = attempts / f"batch-map-{batch}.json"
        batch_maps[batch] = read_json(path) if path.is_file() else None
    bm = batch_maps[batch]
    entry = next((r for r in (bm or {}).get("runs", []) if r.get("run_id") == run_id), None)
    if not bm or bm.get("export_permitted") is not True:
        p.append(f"{run_id}: batch {batch} map missing or export_permitted is not true")
    elif not entry or entry.get("validation") != "VERIFIED" or entry.get("analysis_eligible") is not True \
            or entry.get("effective_outcome") != raw.get("outcome") or entry.get("raw_run_json_sha256") != raw_sha:
        p.append(f"{run_id}: batch {batch} map does not list it VERIFIED/eligible with the same outcome and run.json SHA-256")
    return p


def main(argv=None):
    a = argparse.ArgumentParser(description="S2 analysis input export (selected, eligible, verified attempts only)")
    a.add_argument("--attempts", required=True)
    a.add_argument("--config", required=True, help="hypotheses-s2.json of the analysis commit (read only)")
    a.add_argument("--out", required=True)
    args = a.parse_args(argv)
    attempts, out = Path(args.attempts), Path(args.out)
    if out.exists():
        print("refusing: output directory exists: " + str(out), file=sys.stderr)
        return 2
    mapping = read_json(attempts / "attempt-map.json")
    if mapping.get("schema") != "formal-attempt-map-v1":
        print("refusing: attempt-map.json is not formal-attempt-map-v1", file=sys.stderr)
        return 3
    expected = {cid: c["expected_runs"] for cid, c in read_json(args.config)["s2_conditions"].items()}
    problems, selected, batch_maps = [], [], {}
    for planned, item in sorted(mapping.get("planned", {}).items()):
        if planned.startswith("S2-PILOT-"):
            continue
        run_id = item.get("selected_attempt")
        if not run_id:
            problems.append(f"{planned}: no selected attempt")
            continue
        found = check_selected(attempts, planned, run_id, batch_maps)
        problems += found
        if not found:
            selected.append((planned, run_id))
    counts = {}
    for planned, run_id in selected:
        cid = condition_of(run_id)
        counts[cid] = counts.get(cid, 0) + 1
    for cid in sorted(set(expected) | set(counts)):
        if counts.get(cid, 0) != expected.get(cid, 0):
            problems.append(f"condition {cid}: {counts.get(cid, 0)} exportable selected attempts, expected {expected.get(cid, 0)}")
    if problems:
        print(f"EXPORT_REFUSED: {len(problems)} problem(s); nothing written", file=sys.stderr)
        for line in problems:
            print("  " + line, file=sys.stderr)
        return 3
    chosen = {r for _, r in selected}
    excluded = []
    for d in sorted(p for p in attempts.iterdir() if p.is_dir() and p.name not in chosen):
        if not (d / "request.json").is_file():
            continue
        req = read_json(d / "request.json")
        raw = read_json(d / "run.json") if (d / "run.json").is_file() else {}
        outer = read_json(d / "orchestration.json") if (d / "orchestration.json").is_file() else {}
        if req.get("kind") == "s2-pilot" or str(req.get("planned_run_id", "")).startswith("S2-PILOT-"):
            reason = "pilot"
        elif outer.get("batch_validation") == UNVERIFIABLE:
            reason = "sg_batch_unverifiable_sealed"
        else:
            reason = "not_selected"
        excluded.append({"run_id": d.name, "planned_run_id": req.get("planned_run_id", ""), "sg_batch_id": req.get("sg_batch_id", ""),
                         "raw_outcome": raw.get("outcome", ""), "effective_outcome": outer.get("effective_outcome", ""),
                         "batch_validation": outer.get("batch_validation", ""), "reason": reason})
    runs = out / "runs"
    runs.mkdir(parents=True)
    files = []
    for planned, run_id in sorted(selected, key=lambda x: x[1]):
        src, dst = attempts / run_id, runs / run_id
        shutil.copytree(src, dst, ignore=lambda d, names: [n for n in names if n in SKIP])
        files += [p for p in sorted(dst.rglob("*")) if p.is_file()]
        if sha(dst / "run.json") != sha(src / "run.json"):
            raise SystemExit("copy check failed for " + run_id)
    with open(out / "excluded_attempts.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["run_id", "planned_run_id", "sg_batch_id", "raw_outcome", "effective_outcome",
                                          "batch_validation", "reason"])
        w.writeheader()
        w.writerows(excluded)
    reasons = {}
    for x in excluded:
        reasons[x["reason"]] = reasons.get(x["reason"], 0) + 1
    manifest = {"schema": "s2-analysis-export-v1", "rule": "selected attempt of every non-pilot planned row; run.json PASS/FAIL; "
                "orchestration.json effective_outcome equal, analysis_eligible true, VERIFIED, run.json SHA-256 equal; "
                "batch map export_permitted true listing it VERIFIED/eligible; per condition exactly expected_runs",
                "exported_runs": len(selected), "per_condition": dict(sorted(counts.items())),
                "outcomes": {o: sum(1 for _, r in selected if read_json(runs / r / "run.json")["outcome"] == o) for o in ("PASS", "FAIL")},
                "batches": sorted({read_json(runs / r / "request.json")["sg_batch_id"] for _, r in selected}),
                "excluded_attempts": len(excluded), "excluded_by_reason": dict(sorted(reasons.items())),
                "config_sha256": sha(args.config), "attempt_map_sha256": sha(attempts / "attempt-map.json"),
                "batch_map_sha256": {b: sha(attempts / f"batch-map-{b}.json") for b in sorted(batch_maps)}}
    (out / "EXPORT-MANIFEST.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    files += [out / "excluded_attempts.csv", out / "EXPORT-MANIFEST.json"]
    (out / "SHA256SUMS").write_text("".join(f"{sha(p)}  {p.relative_to(out).as_posix()}\n" for p in files), encoding="utf-8")
    print("EXPORT_OK", out, "runs", len(selected), "excluded", len(excluded), "SHA256SUMS", sha(out / "SHA256SUMS"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
