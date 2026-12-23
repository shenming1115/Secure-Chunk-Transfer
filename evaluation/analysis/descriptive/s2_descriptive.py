#!/usr/bin/env python3
"""S2 descriptive supplement (CP1 commitments: CPU/memory use per component;
isolation latency, reassignment success, verification cost vs. assignments
avoided). DESCRIPTIVE / EXPLORATORY, NOT PRE-REGISTERED: no tests, no p-values,
no Holm family. Definitions: DESCRIPTIVE-METHODS.md (written before any formal
result was seen).

Read-only inputs: the DC attempt root, the SG return root, optionally a
directory of SG snapshot files. Writes only into --out, a new directory.

usage:
  python3 s2_descriptive.py --attempts /root/capstone-demo/s2/attempts \\
      --sg-return /root/capstone-demo/s2/sg-return --out NEW_DIR \\
      [--config ../hypotheses-s2.json] [--sg-snapshot-dir DIR]
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import statistics
import sys
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from trustan.events import EvidenceError, load_events, parse_time  # noqa: E402  existing parser, read only

BANNER = "Descriptive / exploratory, not pre-registered. No hypothesis tests, no p-values, not part of the Holm family."
MALICIOUS = {"persistently_malicious", "on_off_malicious"}
RECEIPT_FAILURES = {"invalid receiver receipt", "missing receiver receipt", "receipt does not match expected chunk"}
SHORT_LIVED = {"prepare", "preparestale", "natsversion", "coordinator"}
UNVERIFIABLE = "SG_BATCH_UNVERIFIABLE_SEALED"


# ---------------------------------------------------------------- helpers
def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def summarize(values):
    """n, median, Q1, Q3 (statistics.quantiles inclusive), min, max of the
    non-missing values; nothing is imputed."""
    vals = sorted(v for v in values if v is not None)
    out = {"n": len(vals), "median": None, "q1": None, "q3": None, "min": None, "max": None}
    if not vals:
        return out
    out.update(median=statistics.median(vals), min=vals[0], max=vals[-1])
    if len(vals) >= 2:
        q = statistics.quantiles(vals, n=4, method="inclusive")
        out.update(q1=q[0], q3=q[2])
    return out


def condition_group(cid):
    return cid[:1] if cid else ""


# ---------------------------------------------------------------- selection
def select_attempts(attempts):
    """Selected, analysis-eligible attempts of export-permitted batches (section 0),
    and the exclusion list of every other attempt directory."""
    attempts = Path(attempts)
    mapping = read_json(attempts / "attempt-map.json")
    if mapping.get("schema") != "formal-attempt-map-v1":
        raise SystemExit("attempt-map.json: unexpected schema")
    batch_maps = {}

    def batch_map(batch_id):
        if batch_id not in batch_maps:
            p = attempts / f"batch-map-{batch_id}.json"
            batch_maps[batch_id] = read_json(p) if p.exists() else None
        return batch_maps[batch_id]

    included, reasons = [], {}
    for planned, item in sorted(mapping.get("planned", {}).items()):
        if planned.startswith("S2-PILOT-"):
            continue
        selected = item.get("selected_attempt")
        if not selected:
            continue
        d = attempts / selected
        try:
            req = read_json(d / "request.json")
            outer = read_json(d / "orchestration.json")
        except (OSError, ValueError):
            reasons[selected] = "missing_files"
            continue
        if req.get("kind") != "s2" or req.get("run_id") != selected:
            reasons[selected] = "not_s2_or_identity_mismatch"
            continue
        if outer.get("analysis_eligible") is not True:
            reasons[selected] = "not_analysis_eligible"
            continue
        bm = batch_map(req.get("sg_batch_id"))
        entry = next((r for r in (bm or {}).get("runs", []) if r.get("run_id") == selected), None)
        if not bm or bm.get("export_permitted") is not True or not entry \
                or entry.get("validation") != "VERIFIED" or entry.get("analysis_eligible") is not True:
            reasons[selected] = "batch_not_export_permitted"
            continue
        included.append({"run_id": selected, "planned_run_id": planned, "dir": d, "request": req, "outer": outer})
    chosen = {r["run_id"] for r in included}
    excluded = []
    for d in sorted(p for p in attempts.iterdir() if p.is_dir()):
        if d.name in chosen:
            continue
        try:
            req = read_json(d / "request.json")
        except (OSError, ValueError):
            continue  # not an attempt directory
        outer = {}
        if (d / "orchestration.json").exists():
            try:
                outer = read_json(d / "orchestration.json")
            except ValueError:
                pass
        raw = {}
        if (d / "run.json").exists():
            try:
                raw = read_json(d / "run.json")
            except ValueError:
                pass
        if req.get("kind") == "s2-pilot" or str(req.get("planned_run_id", "")).startswith("S2-PILOT-"):
            reason = "pilot"
        elif outer.get("batch_validation") == UNVERIFIABLE:
            reason = "sg_batch_unverifiable_sealed"
        elif d.name in reasons:
            reason = reasons[d.name]
        else:
            reason = "not_selected"
        excluded.append({"run_id": d.name, "planned_run_id": req.get("planned_run_id", ""),
                         "sg_batch_id": req.get("sg_batch_id", ""), "raw_outcome": raw.get("outcome", ""),
                         "effective_outcome": outer.get("effective_outcome", ""),
                         "batch_validation": outer.get("batch_validation", ""), "reason": reason})
    return included, excluded


# ---------------------------------------------------------------- part A
def counter_pair(d, role):
    """CPU seconds and memory limit-event deltas of one role, or a flag."""
    s, e = d / f"counters-start-{role}.json", d / f"counters-end-{role}.json"
    if not s.exists() or not e.exists():
        return None, "missing_counters", {}
    try:
        a, b = read_json(s), read_json(e)
        ua, ub = a["cpu_stat"]["usage_usec"], b["cpu_stat"]["usage_usec"]
        ma, mb = a["monotonic"], b["monotonic"]
    except (KeyError, ValueError, TypeError):
        return None, "missing_counters", {}
    if mb < ma:
        return None, "time_reversed", {}
    if ub < ua:
        return None, "counter_reset_or_wrap", {}
    events = {}
    for k in ("high", "max", "oom", "oom_kill"):
        x, y = a.get("memory_events", {}).get(k), b.get("memory_events", {}).get(k)
        events[k] = (y - x) if isinstance(x, int) and isinstance(y, int) and y >= x else None
    return (ub - ua) / 1e6, "", events


def guard_info(d):
    """Median slice sampling interval and the Coordinator CPU lower bound
    (last dc-guard sample minus start counter)."""
    path = d / "dc-guard.jsonl"
    if not path.exists():
        return None, None
    slice_mono, coord_last = [], None
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        sample = row.get("sample")
        if not isinstance(sample, dict):
            continue
        if row.get("role") == "slice" and isinstance(sample.get("monotonic"), (int, float)):
            slice_mono.append(sample["monotonic"])
        if row.get("role") == "coordinator":
            coord_last = sample.get("cpu_stat", {}).get("usage_usec", coord_last)
    gaps = [b - a for a, b in zip(slice_mono, slice_mono[1:]) if b >= a]
    interval = statistics.median(gaps) if gaps else None
    lower = None
    try:
        start = read_json(d / "counters-start-coordinator.json")["cpu_stat"]["usage_usec"]
        if isinstance(coord_last, int) and coord_last >= start:
            lower = (coord_last - start) / 1e6
    except (OSError, KeyError, ValueError):
        pass
    return interval, lower


def resource_rows(run):
    req, d = run["request"], run["dir"]
    row = req["row"]
    specs = req["s2"]["agents"]
    roles = [("nats", "nats", ""), ("receiver", "receiver", "")]
    roles += [(f"a{i}", spec[0], spec[1]) for i, spec in enumerate(specs)]
    out = []
    for role, name, truth in roles:
        cpu, flag, events = counter_pair(d, role)
        out.append({"run_id": run["run_id"], "condition_id": row["condition_id"], "group": condition_group(row["condition_id"]),
                    "file_mib": row["file_mib"], "mode": row["mode"], "role": role, "component": name,
                    "ground_truth": truth, "cpu_seconds": cpu, "flag": flag,
                    **{f"memory_events_{k}_delta": v for k, v in events.items()}})
    for role in sorted(SHORT_LIVED):
        out.append({"run_id": run["run_id"], "condition_id": row["condition_id"], "group": condition_group(row["condition_id"]),
                    "file_mib": row["file_mib"], "mode": row["mode"], "role": role, "component": role, "ground_truth": "",
                    "cpu_seconds": None, "flag": "short_lived_no_end_counter"})
    return out


def role_class(r):
    if r["role"] in ("nats", "receiver") or r["role"] in SHORT_LIVED:
        return r["role"]
    if r["ground_truth"] and r["ground_truth"] != "honest":
        return "agent:" + r["component"]   # attack, slow, temporary agents by id
    return "agent:honest"


def sender_batches(sg_return, exported_batches):
    rows, skipped = [], []
    root = Path(sg_return)
    for d in sorted(p for p in root.iterdir() if p.is_dir()) if root.exists() else []:
        try:
            start = read_json(d / "batch-start.json")
        except (OSError, ValueError):
            continue
        bid = start.get("batch_id", "")
        if bid not in exported_batches:
            skipped.append({"batch_id": bid, "reason": "batch not export_permitted or no included run"})
            continue
        rec = {"batch_id": bid, "runs_included": exported_batches[bid], "sender_cpu_seconds": None, "flag": "",
               "batch_seconds": None}
        try:
            a, b = read_json(d / "sender-counters-start.json"), read_json(d / "sender-counters-end.json")
            ua, ub = a["cpu_stat"]["usage_usec"], b["cpu_stat"]["usage_usec"]
            if b["monotonic"] < a["monotonic"]:
                rec["flag"] = "time_reversed"
            elif ub < ua:
                rec["flag"] = "counter_reset_or_wrap"
            else:
                rec["sender_cpu_seconds"] = (ub - ua) / 1e6
        except (OSError, KeyError, ValueError):
            rec["flag"] = "missing_counters"
        try:
            end = read_json(d / "batch-end.json")
            t0, t1 = parse_time(start["utc"]), parse_time(end["ended_utc"])
            rec["batch_seconds"] = (t1 - t0).total_seconds() if t1 >= t0 else None
        except (OSError, KeyError, ValueError, TypeError):
            pass
        rows.append(rec)
    return rows, skipped


SCOPES = ("enp1s0", "wg0", "wg-de2", "sing-box")
KEYMAP = {"rx_bytes": "rx_bytes", "rx": "rx_bytes", "tx_bytes": "tx_bytes", "tx": "tx_bytes",
          "cpuusagensec": "CPUUsageNSec", "memorycurrent": "MemoryCurrent", "nrestarts": "NRestarts"}


def parse_snapshot(text):
    """Grammar of DESCRIPTIVE-METHODS.md 1: key=value tokens, or a two-token line
    'key value'; an optional leading scope word. Returns (values, unrecognised lines)."""
    values, unknown = {}, []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        tokens = line.split()
        scope = ""
        if tokens[0].rstrip(":") in SCOPES:
            scope = tokens[0].rstrip(":")
            tokens = tokens[1:]
        pairs = []
        if tokens and all("=" in t for t in tokens):
            pairs = [t.split("=", 1) for t in tokens]
        elif len(tokens) == 2 and "=" not in tokens[0]:
            pairs = [tokens]
        if not pairs:
            unknown.append(raw)
            continue
        hit = False
        for k, v in pairs:
            key = k.strip().rstrip(":")
            if "." in key and key.split(".", 1)[0] in SCOPES and not scope:
                sc, key = key.split(".", 1)
            else:
                sc = scope
            norm = KEYMAP.get(key.lower())
            if key.lower() in ("time", "utc"):
                values["time"] = v
                hit = True
            elif norm and sc:
                try:
                    values[f"{sc}.{norm}"] = int(v)
                    hit = True
                except ValueError:
                    pass
        if not hit:
            unknown.append(raw)
    return values, unknown


def snapshot_deltas(snap_dir, batches):
    rows = []
    for bid in sorted(batches):
        rec = {"batch_id": bid, "status": "", "unrecognised_lines": 0}
        if not snap_dir:
            rec["status"] = "no snapshot directory given"
            rows.append(rec)
            continue
        s, e = Path(snap_dir) / f"snap-{bid}-start.txt", Path(snap_dir) / f"snap-{bid}-end.txt"
        if not s.exists() or not e.exists():
            rec["status"] = "snapshot file missing"
            rows.append(rec)
            continue
        a, ua = parse_snapshot(s.read_text(encoding="utf-8", errors="replace"))
        b, ub = parse_snapshot(e.read_text(encoding="utf-8", errors="replace"))
        rec["unrecognised_lines"] = len(ua) + len(ub)
        for key in sorted(set(a) | set(b)):
            if key == "time":
                continue
            if key in a and key in b and key != "sing-box.MemoryCurrent":
                d = b[key] - a[key]
                rec[key + "_delta"] = d if d >= 0 else None
                if d < 0:
                    rec["status"] += f"{key} decreased (reset/restart); "
            elif key == "sing-box.MemoryCurrent":
                rec["sing-box.MemoryCurrent_start"] = a.get(key)
                rec["sing-box.MemoryCurrent_end"] = b.get(key)
        rec["status"] = rec["status"] or "ok"
        rows.append(rec)
    return rows


# ---------------------------------------------------------------- part B
def is_security_failure(e):
    return e.type == "result" and ((e.status == "rejected" and e.reason != "write_failed")
                                   or (e.status == "ignored" and e.reason in RECEIPT_FAILURES))


def key_of(e):
    return int(e.raw.get("chunk_index") or 0), int(e.raw.get("attempt") or 0)


def fault_first(d, agent):
    p = d / f"fault-{agent}.jsonl"
    if not p.exists():
        return None
    first = None
    for line in p.read_text(encoding="utf-8").splitlines():
        try:
            t = parse_time(json.loads(line).get("ts"))
        except (ValueError, AttributeError):
            continue
        if t and (first is None or t < first):
            first = t
    return first


def scheduler_update_quarantines(d):
    p = d / "coordinator.log"
    if not p.exists():
        return set()
    return set(re.findall(r"QUARANTINE agent=(\S+) reason=scheduler_update", p.read_text(encoding="utf-8", errors="replace")))


def isolation_rows(run, events):
    req, d = run["request"], run["dir"]
    truth = {a: t for a, t, _ in req["s2"]["agents"]}
    agents = list(truth)
    via_log = scheduler_update_quarantines(d)
    assignments = [e for e in events if e.type == "assignment"]
    rows = []
    for agent in agents:
        sec = sorted((e for e in events if e.agent_id == agent and is_security_failure(e)), key=lambda e: e.time)
        quar = sorted((e for e in events if e.type == "quarantine" and e.agent_id == agent), key=lambda e: e.time)
        malicious = truth[agent] in MALICIOUS
        if not malicious and not quar:
            continue
        rec = {"run_id": run["run_id"], "condition_id": req["row"]["condition_id"], "mode": req["row"]["mode"],
               "scenario": req["row"]["scenario"], "agent_id": agent, "ground_truth": truth[agent],
               "security_failures": len(sec), "isolated": bool(quar), "status": "", "latency_s": None,
               "aux_latency_from_injection_s": None, "security_failures_before_quarantine": None,
               "assignments_to_agent_after": None, "assignments_after": None, "n_agents": len(agents),
               "equal_share_avoided_assignments": None, "pre_isolation_mean_failed_assignment_s": None}
        if not malicious:
            rec["status"] = "honest_agent_quarantined"
        elif not quar:
            rec["status"] = ("isolated_without_event" if agent in via_log else
                             "no_security_failure" if not sec else "security_failures_not_isolated")
        else:
            tq = quar[0].time
            if not sec or tq < sec[0].time:
                rec["status"] = "quarantine_before_first_security_failure"
            else:
                rec["status"] = "isolated"
                rec["latency_s"] = (tq - sec[0].time).total_seconds()
            rec["security_failures_before_quarantine"] = sum(1 for e in sec if e.time <= tq)
            inj = fault_first(d, agent)
            if inj is not None and tq >= inj:
                rec["aux_latency_from_injection_s"] = (tq - inj).total_seconds()
            after = [e for e in assignments if e.time > tq]
            rec["assignments_after"] = len(after)
            rec["assignments_to_agent_after"] = sum(1 for e in after if e.agent_id == agent)
            rec["equal_share_avoided_assignments"] = len(after) / len(agents) - rec["assignments_to_agent_after"]
            assigned_at = {key_of(e): e.time for e in assignments if e.agent_id == agent}
            waits = [(e.time - assigned_at[key_of(e)]).total_seconds() for e in sec
                     if e.time <= tq and key_of(e) in assigned_at and e.time >= assigned_at[key_of(e)]]
            rec["pre_isolation_mean_failed_assignment_s"] = statistics.mean(waits) if waits else None
        rows.append(rec)
    return rows


def reassignment_rows(run, events):
    """Per run: chunks reassigned after a failure, by cause of the first failure."""
    assign = {}
    for e in events:
        if e.type == "assignment":
            assign.setdefault(key_of(e)[0], []).append(e)
    results = {}
    for e in events:
        if e.type in ("result", "timeout"):
            results.setdefault(key_of(e), []).append(e)
    counts = {c: {"reassigned": 0, "other_agent": 0, "same_agent": 0, "never_completed": 0}
              for c in ("security", "transport_or_timeout", "write_failed")}
    for chunk, lst in assign.items():
        lst.sort(key=lambda e: (e.time, key_of(e)[1]))
        failures, completions = [], []
        for a in lst:
            k = (chunk, key_of(a)[1])
            for r in results.get(k, []):
                cause = None
                if r.type == "timeout":
                    cause = "transport_or_timeout"
                elif is_security_failure(r):
                    cause = "security"
                elif r.status == "failed":
                    cause = "transport_or_timeout"
                elif r.status == "rejected" and r.reason == "write_failed":
                    cause = "write_failed"
                elif r.type == "result" and r.status == "completed":
                    # "completed" is logged only when the scheduler accepted the result
                    # (a receipt that fails verification is logged as "ignored").
                    completions.append((r.time, r.agent_id or a.agent_id))
                if cause:
                    failures.append((r.time, cause, a.agent_id))
        if not failures:
            continue
        failures.sort(key=lambda x: x[0])
        first_fail_time, first_cause = failures[0][0], failures[0][1]
        if not any(a.time > first_fail_time for a in lst):
            continue
        failed_agents = {agent for _, _, agent in failures}
        counts[first_cause]["reassigned"] += 1
        winner = min(completions)[1] if completions else None
        if winner is None:
            counts[first_cause]["never_completed"] += 1
        elif winner in failed_agents:
            counts[first_cause]["same_agent"] += 1
        else:
            counts[first_cause]["other_agent"] += 1
    row = run["request"]["row"]
    out = {"run_id": run["run_id"], "condition_id": row["condition_id"], "mode": row["mode"]}
    for c, v in counts.items():
        for k, n in v.items():
            out[f"{c}_{k}"] = n
    return out


def crypto_row(run, events):
    row = run["request"]["row"]
    rec = {"run_id": run["run_id"], "condition_id": row["condition_id"], "mode": row["mode"], "file_mib": row["file_mib"],
           "chunk_kib": row["chunk_kib"], "status": "", "chunk_hash_s": None, "chunk_auth_s": None, "final_hash_s": None,
           "chunk_hash_us_per_file_chunk": None}
    final = [e for e in events if e.type == "final"]
    if not final:
        rec["status"] = "no_final_event"
        return rec
    m = final[-1].metrics
    if m.get("receiver_crypto_timing_complete") is not True:
        rec["status"] = "crypto_timing_incomplete"
        return rec
    try:
        h, au, fh = (int(m[k]) for k in ("receiver_chunk_hash_nanoseconds", "receiver_chunk_auth_nanoseconds",
                                          "receiver_final_hash_nanoseconds"))
    except (KeyError, TypeError, ValueError):
        rec["status"] = "crypto_timing_missing"
        return rec
    if min(h, au, fh) < 0:
        rec["status"] = "negative_timing"
        return rec
    chunks = -(-int(row["file_mib"]) * 1024 // int(row["chunk_kib"]))
    rec.update(status="ok", chunk_hash_s=h / 1e9, chunk_auth_s=au / 1e9, final_hash_s=fh / 1e9,
               chunk_hash_us_per_file_chunk=h / 1e3 / chunks)
    return rec


# ---------------------------------------------------------------- output
def write_csv(path, rows, header=None):
    header = header or sorted({k for r in rows for k in r})
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=header, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: ("" if r.get(k) is None else r.get(k)) for k in header})


def grouped(rows, keys, metric):
    groups = {}
    for r in rows:
        groups.setdefault(tuple(r[k] for k in keys), []).append(r)
    out = []
    for k, rs in sorted(groups.items(), key=lambda x: tuple(str(v) for v in x[0])):
        s = summarize(r[metric] for r in rs)
        out.append({**dict(zip(keys, k)), "metric": metric, **s, "missing": len(rs) - s["n"]})
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description=BANNER)
    p.add_argument("--attempts", required=True)
    p.add_argument("--sg-return", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--config", default=str(HERE.parent / "hypotheses-s2.json"))
    p.add_argument("--sg-snapshot-dir")
    a = p.parse_args(argv)
    out = Path(a.out)
    if out.exists():
        print("refusing: output directory exists: " + str(out), file=sys.stderr)
        return 2
    included, excluded = select_attempts(a.attempts)
    out.mkdir(parents=True)
    expected = {cid: c["expected_runs"] for cid, c in read_json(a.config)["s2_conditions"].items()}
    per_cond = {}
    for r in included:
        per_cond[r["request"]["row"]["condition_id"]] = per_cond.get(r["request"]["row"]["condition_id"], 0) + 1
    res, iso, reas, cry, notes = [], [], [], [], []
    for run in included:
        res += resource_rows(run)
        interval, lower = guard_info(run["dir"])
        notes.append({"run_id": run["run_id"], "condition_id": run["request"]["row"]["condition_id"],
                      "dc_guard_slice_interval_median_s": interval, "coordinator_cpu_lower_bound_s": lower})
        try:
            events = load_events(run["dir"] / "events.jsonl")
        except EvidenceError as e:
            reas.append({"run_id": run["run_id"], "condition_id": run["request"]["row"]["condition_id"],
                         "mode": run["request"]["row"]["mode"], "events_error": str(e)})
            cry.append({"run_id": run["run_id"], "condition_id": run["request"]["row"]["condition_id"], "status": "events_unreadable"})
            continue
        iso += isolation_rows(run, events)
        reas.append(reassignment_rows(run, events))
        cry.append(crypto_row(run, events))
    for r in res:
        r["role_class"] = role_class(r)
    batches = {}
    for r in included:
        batches[r["request"]["sg_batch_id"]] = batches.get(r["request"]["sg_batch_id"], 0) + 1
    sender, sender_skipped = sender_batches(a.sg_return, batches)
    snaps = snapshot_deltas(a.sg_snapshot_dir, batches)
    write_csv(out / "excluded_attempts.csv", excluded,
              ["run_id", "planned_run_id", "sg_batch_id", "raw_outcome", "effective_outcome", "batch_validation", "reason"])
    write_csv(out / "included_per_condition.csv",
              [{"condition_id": c, "group": condition_group(c), "included": per_cond.get(c, 0), "expected_runs": n,
                "difference": per_cond.get(c, 0) - n} for c, n in sorted(expected.items())])
    write_csv(out / "resource_per_run_role.csv", res)
    write_csv(out / "resource_summary.csv", grouped(res, ["group", "condition_id", "file_mib", "role_class"], "cpu_seconds"))
    write_csv(out / "resource_run_notes.csv", notes)
    write_csv(out / "sg_sender_per_batch.csv", sender)
    write_csv(out / "sg_sender_batches_not_reported.csv", sender_skipped, ["batch_id", "reason"])
    write_csv(out / "sg_background_per_batch.csv", snaps)
    write_csv(out / "isolation_per_agent.csv", iso)
    iso_ok = [r for r in iso if r["status"] == "isolated"]
    write_csv(out / "isolation_summary.csv",
              grouped(iso_ok, ["condition_id", "mode"], "latency_s")
              + grouped(iso_ok, ["condition_id", "mode"], "aux_latency_from_injection_s")
              + grouped(iso_ok, ["condition_id", "mode"], "security_failures_before_quarantine"))
    status_counts = {}
    for r in iso:
        k = (r["condition_id"], r["mode"], r["status"])
        status_counts[k] = status_counts.get(k, 0) + 1
    write_csv(out / "isolation_status_counts.csv",
              [{"condition_id": k[0], "mode": k[1], "status": k[2], "count": v} for k, v in sorted(status_counts.items())])
    write_csv(out / "reassignment_per_run.csv", reas)
    sums = {}
    for r in reas:
        if "events_error" in r:
            continue
        s = sums.setdefault((r["condition_id"], r["mode"]), {})
        for k, v in r.items():
            if isinstance(v, int) and k not in ("run_id",):
                s[k] = s.get(k, 0) + v
    reas_sum = []
    for (cid, mode), s in sorted(sums.items()):
        denom = s.get("security_reassigned", 0) + s.get("transport_or_timeout_reassigned", 0)
        num = s.get("security_other_agent", 0) + s.get("transport_or_timeout_other_agent", 0)
        reas_sum.append({"condition_id": cid, "mode": mode, "denominator_excl_write_failed": denom,
                         "numerator_other_agent": num, "rate": (num / denom) if denom else None, **s})
    write_csv(out / "reassignment_summary.csv", reas_sum)
    write_csv(out / "verification_cost_per_run.csv", cry)
    write_csv(out / "verification_cost_summary.csv",
              grouped([r for r in cry if r.get("status") == "ok"], ["condition_id", "mode"], "chunk_hash_s")
              + grouped([r for r in cry if r.get("status") == "ok"], ["condition_id", "mode"], "chunk_hash_us_per_file_chunk"))
    write_csv(out / "assignments_after_isolation_summary.csv",
              grouped(iso_ok, ["condition_id", "mode"], "assignments_to_agent_after")
              + grouped(iso_ok, ["condition_id", "mode"], "equal_share_avoided_assignments")
              + grouped(iso_ok, ["condition_id", "mode"], "pre_isolation_mean_failed_assignment_s"))
    reasons = {}
    for x in excluded:
        reasons[x["reason"]] = reasons.get(x["reason"], 0) + 1
    summary = {"banner": BANNER, "included_attempts": len(included), "excluded_attempts": len(excluded),
               "excluded_by_reason": reasons, "batches_included": batches,
               "missing": {"resource_cpu": sum(1 for r in res if r["cpu_seconds"] is None and r["role"] not in SHORT_LIVED),
                           "verification_cost": sum(1 for r in cry if r.get("status") != "ok"),
                           "events_unreadable": sum(1 for r in reas if "events_error" in r)},
               "gaps": ["memory peak/current is not recorded anywhere (no memory.current/memory.peak/MemoryPeak); "
                        "only memory_events limit-event deltas are reported",
                        "short-lived roles (coordinator, prepare, preparestale, natsversion) have no end counter; "
                        "coordinator CPU is given only as a lower bound from the last dc-guard sample",
                        "the SG Sender serves a whole batch: CPU per batch, not per run",
                        "quarantines decided in the scheduler tick are only in coordinator.log (second precision): counted, no latency"]}
    (out / "SUMMARY.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out / "README.txt").write_text(BANNER + "\nDefinitions: DESCRIPTIVE-METHODS.md of the analysis repository.\n"
                                    "Servers: Server A = DC (Coordinator, Receiver, NATS, Agents); Server B = SG (Sender).\n",
                                    encoding="utf-8")
    print("S2_DESCRIPTIVE_DONE", out, "included", len(included), "excluded", len(excluded))
    return 0


if __name__ == "__main__":
    sys.exit(main())
