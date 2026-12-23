"""B-only data contracts, API probes and classification; no plan generation."""
import csv
import datetime
import hashlib
import http.client
import json
import math
import os
import re
import socket
import time
import uuid
from pathlib import Path
from common import *

PM = "persistent-malicious"
TEMP = "temporary-timeout-and-recovery"
SHARED = "shared-network-fault-with-malicious-control"
FIXED = "config/ablation.fixed-threshold.json"
FULL = "config/scheduler.example.json"
ABLATE = "config/ablation.no-shared-network-awareness.json"
REPEAT3 = "config/scheduler.repeat3-candidate.json"
NATS_SHA = "10349df47db4dd28d998870f3f7b2b88b01bf11adfdffac56ec9a475cf5ec5ac"
BUILD_INFO_SHA = "fe60439163fcdb7df0efb5a00b3d8452a0789549b1fa0f2c6a68483f4a196a45"
REVIEWER_FIXTURE_SHA = "4926336c9b04cfb2123acf02fff6d5f3156896b19c2f031ee63ed3627d26f92b"
A_MANIFEST_SHA = "811cb245e49adfea629ddb4f3436f2c1a0d45531bf4115135a7759f4a67fe601"
A_REPORT_SHA = "0129d09401f2466b615a4ede4a8cb15339c5ab9d28f367aa6531531beb650be1"
CONFIG_SHA = {
    FIXED: "c34015ef7829ebb305e4ecaaab62aa958a5d2285f6d7e4565b0534ce828eadc3",
    FULL: "c03d0a89824db348a4decfc3c7308be8a4596def2d0e9c62670cd8634efb40b2",
    ABLATE: "74de21b2445cb6c14aa3a5aedb887ebd7d97df13ad7c2274f67f91a200a70dec",
    REPEAT3: "8a0916c9f6bc4d023ad3d5c84fe37e1eddb7b738d26597c39662f119ee452789",
}
CONDITIONS = [
    ("C01", PM, "verification-only", "full", ""),
    ("C02", PM, "verification-driven-fixed", "full", FIXED),
    ("C03", PM, "dual-trust-adaptive", "full", FULL),
    ("C04", PM, "performance-only", "full", ""),
    ("C05", TEMP, "verification-only", "full", ""),
    ("C06", TEMP, "verification-driven-fixed", "full", FIXED),
    ("C07", TEMP, "dual-trust-adaptive", "full", FULL),
    ("C08", SHARED, "dual-trust-adaptive", "full", FULL),
    ("C09", SHARED, "dual-trust-adaptive", "no-shared-network-awareness", ABLATE),
    ("C10", SHARED, "dual-trust-adaptive-repeat3", "full", REPEAT3),
]
RUN_KEYS = [
    "run_id", "outcome", "incomplete_reason", "failure_reason", "source_sha256",
    "received_sha256", "received_matches_source", "mode", "scenario", "variant",
    "repetition", "seed", "budget_seconds", "scheduler_config", "transport", "startup",
    "gate_passed_utc", "coordinator_started_utc", "coordinator_exit_code",
    "file_size_mb", "chunk_size_kb", "ground_truth", "fault",
]
CREATE_WIRE_SHA = "f4ab6c609c4d9dbfe2d50f2e99d998fc27709f2590ecc76228d6e80ebd932605"
FORBIDDEN_STREAM_FEATURES = ("no_ack", "sealed", "deny_delete", "deny_purge", "allow_rollup_hdrs",
                             "discard_new_per_subject", "allow_atomic", "allow_batched",
                             "allow_msg_counter", "allow_msg_schedules")
STREAM_RELATIONSHIPS = ("mirror", "sources", "placement", "republish", "subject_transform")


def parse_utc(text):
    need(isinstance(text, str), "UTC string required")
    d = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    need(d.tzinfo is not None and d.utcoffset() == datetime.timedelta(0), "UTC timezone required")
    return d


def plan_row(path, expected_sha, planned_id):
    need(sha(trusted_file(path)) == expected_sha, "reviewed plan SHA mismatch")
    with Path(path).open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    need(len(rows) == 200, "reviewed formal plan must carry 200 rows")
    required = {"run_id", "scenario", "mode", "variant", "repetition", "seed",
                "scheduler_config", "scheduler_config_sha256"}
    seen, counts = set(), {}
    for row in rows:  # Validation only. This function never executes a row.
        need(required <= set(row) and None not in row, "plan columns mismatch")
        condition = next((c for c in CONDITIONS if tuple(row[k] for k in
                         ("scenario", "mode", "variant", "scheduler_config")) == c[1:]), None)
        need(condition is not None, "unapproved plan condition")
        rep, seed = int(row["repetition"]), int(row["seed"])
        need(1 <= rep <= 20 and seed == 24018566 + rep * 1000, "paired seed mismatch")
        name = row["scenario"] + "-" + row["mode"] + "-" + row["variant"] + "-r" + str(rep)
        need(row["run_id"] == name and name not in seen, "canonical plan ID mismatch/duplicate")
        need(row["scheduler_config_sha256"] == CONFIG_SHA.get(row["scheduler_config"], ""),
             "plan raw config SHA mismatch")
        seen.add(name)
        counts[condition[0]] = counts.get(condition[0], 0) + 1
    need(all(counts.get(c[0]) == 20 for c in CONDITIONS), "condition repeats mismatch")
    order = sorted(rows, key=lambda r: (hashlib.sha256(
        ("24018566\n" + r["run_id"]).encode("utf-8")).digest(), r["run_id"].encode("utf-8")))
    need([r["run_id"] for r in rows] == [r["run_id"] for r in order],
         "plan not reviewed SHA256-sort-v1 order")
    selected = [r for r in rows if r["run_id"] == planned_id]
    need(len(selected) == 1, "selected single plan ID missing")
    result = dict(selected[0])
    result.update(repetition=int(result["repetition"]), seed=int(result["seed"]))
    return result


# --- Supplementary study S1 (deviation D9): C05-C07 only, scheduled coordinator start. ---
S1_CONDITIONS = ("C05", "C06", "C07")
S1_COORDINATOR_DELAY_MS = 5000   # coordinator launched at anchor + 5.0 s (gate max observed 3.4 s)
S1_FAULT_OFFSET_MS = 4000        # fault window opens 4.0 s after the scheduled coordinator start
S1_SALT = "24018566-S1\n"


def s1_plan_row(path, expected_sha, planned_id):
    need(sha(trusted_file(path)) == expected_sha, "reviewed S1 plan SHA mismatch")
    with Path(path).open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    need(len(rows) == 60, "reviewed S1 plan must carry 60 rows")
    required = {"run_id", "scenario", "mode", "variant", "repetition", "seed",
                "scheduler_config", "scheduler_config_sha256"}
    seen, counts = set(), {}
    for row in rows:  # Validation only. This function never executes a row.
        need(required <= set(row) and None not in row, "S1 plan columns mismatch")
        condition = next((c for c in CONDITIONS if c[0] in S1_CONDITIONS and tuple(row[k] for k in
                         ("scenario", "mode", "variant", "scheduler_config")) == c[1:]), None)
        need(condition is not None, "unapproved S1 plan condition")
        rep, seed = int(row["repetition"]), int(row["seed"])
        need(1 <= rep <= 20 and seed == 24018566 + rep * 1000, "S1 paired seed mismatch")
        name = "S1-" + row["scenario"] + "-" + row["mode"] + "-" + row["variant"] + "-r" + str(rep)
        need(row["run_id"] == name and name not in seen, "canonical S1 plan ID mismatch/duplicate")
        need(row["scheduler_config_sha256"] == CONFIG_SHA.get(row["scheduler_config"], ""),
             "S1 plan raw config SHA mismatch")
        seen.add(name)
        counts[condition[0]] = counts.get(condition[0], 0) + 1
    need(all(counts.get(c) == 20 for c in S1_CONDITIONS), "S1 condition repeats mismatch")
    order = sorted(rows, key=lambda r: (hashlib.sha256((S1_SALT + r["run_id"]).encode("utf-8")).digest(),
                                        r["run_id"].encode("utf-8")))
    need([r["run_id"] for r in rows] == [r["run_id"] for r in order], "S1 plan not SHA256-sort order")
    selected = [r for r in rows if r["run_id"] == planned_id]
    need(len(selected) == 1, "selected S1 plan ID missing")
    result = dict(selected[0])
    result.update(repetition=int(result["repetition"]), seed=int(result["seed"]))
    return result


def s1_plan_rows():
    rows = []
    for c in CONDITIONS:
        if c[0] not in S1_CONDITIONS:
            continue
        for rep in range(1, 21):
            rows.append({"run_id": "S1-" + c[1] + "-" + c[2] + "-" + c[3] + "-r" + str(rep),
                         "scenario": c[1], "mode": c[2], "variant": c[3], "repetition": str(rep),
                         "seed": str(24018566 + rep * 1000), "scheduler_config": c[4],
                         "scheduler_config_sha256": CONFIG_SHA[c[4]] if c[4] else ""})
    return sorted(rows, key=lambda r: (hashlib.sha256((S1_SALT + r["run_id"]).encode("utf-8")).digest(),
                                       r["run_id"].encode("utf-8")))


def s1_pilot_row(condition_id, repetition):
    need(condition_id in S1_CONDITIONS and 1 <= repetition <= 3, "S1 timing pilot is exactly C05-C07 x3")
    c = next(c for c in CONDITIONS if c[0] == condition_id)
    seed = 99100000 + int(condition_id[1:]) * 10 + repetition
    return {"run_id": "S1PILOT-" + condition_id + "-r" + str(repetition),
            "scenario": c[1], "mode": c[2], "variant": c[3], "repetition": repetition,
            "seed": seed, "scheduler_config": c[4], "scheduler_config_sha256": CONFIG_SHA.get(c[4], "")}


def pilot_row(condition_id, repetition):
    need(condition_id in ("C03", "C08") and 1 <= repetition <= 3, "pilot is exactly C03/C08 x3")
    c = next(c for c in CONDITIONS if c[0] == condition_id)
    seed = 99000000 + repetition + (3 if condition_id == "C08" else 0)
    return {"run_id": "PILOT-" + condition_id + "-r" + str(repetition),
            "scenario": c[1], "mode": c[2], "variant": c[3], "repetition": repetition,
            "seed": seed, "scheduler_config": c[4], "scheduler_config_sha256": CONFIG_SHA[c[4]]}


def agents(scenario):
    if scenario == PM:
        return [("evil-agent", "persistently_malicious", ["-tamper-rate", "1.0"]),
                ("normal-agent", "honest", []), ("healthy-extra-2", "honest", []),
                ("healthy-extra-3", "honest", [])]
    if scenario == TEMP:
        return [("temporary-agent", "intermittently_unavailable", []), ("normal-agent", "honest", []),
                ("second-honest-agent", "honest", []), ("healthy-extra-3", "honest", [])]
    need(scenario == SHARED, "unknown scenario")
    return [("network-agent-a", "intermittently_unavailable", []),
            ("network-agent-b", "intermittently_unavailable", []),
            ("on-off-agent", "on_off_malicious", ["-on-off-period", "4", "-on-off-malicious", "1"]),
            ("normal-agent", "honest", [])]


def fault_at(scenario, seed, anchor, schedule="v1"):
    if scenario == PM:
        return None
    if schedule == "s1":
        need(scenario == TEMP, "S1 schedule applies to the single-fault scenario only")
        coordinator_at = anchor + datetime.timedelta(milliseconds=S1_COORDINATOR_DELAY_MS)
        onset = S1_COORDINATOR_DELAY_MS + S1_FAULT_OFFSET_MS
        duration = 2500 + 200 * (seed % 3)
        start = anchor + datetime.timedelta(milliseconds=onset)
        end = start + datetime.timedelta(milliseconds=duration)
        return {"affected_agents": ["temporary-agent"], "schedule": "s1",
                "anchor_utc": anchor.isoformat(timespec="microseconds"), "anchor": "before_first_agent_launch",
                "coordinator_scheduled_utc": coordinator_at.isoformat(timespec="microseconds"),
                "coordinator_delay_ms": S1_COORDINATOR_DELAY_MS, "fault_offset_after_coordinator_ms": S1_FAULT_OFFSET_MS,
                "onset_ms": onset, "duration_ms": duration, "duration_rule": "2500 + 200*(seed%3)",
                "start_utc": start.isoformat(timespec="microseconds"),
                "end_utc": end.isoformat(timespec="microseconds")}
    need(schedule == "v1", "unknown fault schedule")
    onset = 1500
    duration = (6000 if scenario == SHARED else 2500) + 200 * (seed % 3)
    start = anchor + datetime.timedelta(milliseconds=onset)
    end = start + datetime.timedelta(milliseconds=duration)
    return {"affected_agents": ["temporary-agent"] if scenario == TEMP else ["network-agent-a", "network-agent-b"],
            "anchor_utc": anchor.isoformat(timespec="microseconds"), "anchor": "before_first_agent_launch",
            "onset_ms": onset, "duration_ms": duration,
            "duration_rule": ("6000" if scenario == SHARED else "2500") + " + 200*(seed%3)",
            "start_utc": start.isoformat(timespec="microseconds"),
            "end_utc": end.isoformat(timespec="microseconds")}


def http_get(host, port, path, expected_size, deadline, source=None):
    remaining = deadline - time.monotonic()
    need(remaining > 0, "HTTP startup gate deadline")
    conn = http.client.HTTPConnection(host, port, timeout=remaining,
                                      source_address=(source, 0) if source else None)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        need(response.status == 200, "HTTP endpoint unavailable")
        length = response.getheader("Content-Length")
        if length is not None:
            need(length == str(expected_size), "HTTP Content-Length mismatch")
        data = response.read(expected_size + 1)
        need(len(data) == expected_size and time.monotonic() <= deadline, "HTTP size/deadline mismatch")
        return data
    finally:
        conn.close()


def probe_sg(root, fixture, deadline):
    need(http_get(SG, 9000, "/health", 3, deadline, DC) == b"ok\n", "SG health mismatch")
    samples = []
    for sample in fixture["samples"]:
        data = http_get(SG, 9000, "/chunk?offset=" + str(sample["offset"]) +
                        "&size=" + str(sample["size"]), sample["size"], deadline, DC)
        digest = hashlib.sha256(data).hexdigest()
        need(digest == sample["sha256"], "SG public fixture sample SHA mismatch")
        samples.append({"offset": sample["offset"], "size": sample["size"], "sha256": digest})
    write_json(root / ("sg-probe-" + uuid.uuid4().hex + ".json"),
               {"utc": utc(), "source_ip": DC, "endpoint": SG + ":9000",
                "health": "ok", "samples": samples, "full_source_sha256_from_receipt": fixture["source_sha256"]})


def js_api(subject, data, deadline):
    # ONLY API reply inbox is subscribed. Never add interest to transfer.task subjects.
    inbox = "_INBOX.fl2." + uuid.uuid4().hex
    need(subject.startswith("$JS.API.STREAM."), "API subject outside stream control")
    with socket.create_connection(("127.0.0.1", 4222), timeout=max(0.001, deadline-time.monotonic())) as s:
        reader = s.makefile("rb")
        info_line = reader.readline()
        need(info_line.startswith(b"INFO "), "not a NATS server")
        server_info = json.loads(info_line[5:])
        need(isinstance(server_info, dict) and server_info.get("version") == "2.14.2"
             and server_info.get("jetstream") is True, "Exact NATS version/JetStream INFO gate failed")
        need(not server_info.get("auth_required") and not server_info.get("tls_required"),
             "Only the reviewed local public-demo NATS connection is permitted")
        # CREATE uses the hash-verified frozen wire bytes without reserialization.
        body = data if isinstance(data, bytes) else json.dumps(data, separators=(",", ":")).encode()
        s.sendall(b'CONNECT {"verbose":false,"pedantic":false}\r\n'
                  + ("SUB " + inbox + " 1\r\n").encode()
                  + ("PUB " + subject + " " + inbox + " " + str(len(body)) + "\r\n").encode()
                  + body + b"\r\n")
        while True:
            remaining = deadline - time.monotonic()
            need(remaining > 0, "JS precreate gate deadline")
            s.settimeout(remaining)
            line = reader.readline()
            need(line, "JS API connection closed")
            if line.startswith(b"PING"):
                s.sendall(b"PONG\r\n")
            elif line.startswith(b"-ERR"):
                raise EvidenceError("NATS protocol error")
            elif line.startswith(b"MSG "):
                fields = line.split()
                need(fields[1].decode() == inbox and fields[2] == b"1", "foreign API reply")
                size = int(fields[-1])
                need(0 < size <= 1048576, "API reply size invalid")
                raw = reader.read(size + 2)
                need(len(raw) == size + 2 and raw[-2:] == b"\r\n", "partial JS API payload")
                reply = json.loads(raw[:-2])
                need("error" not in reply, "JS API error: " + str(reply.get("error")))
                return reply


def validate_effective_stream(config, effective):
    need(isinstance(config, dict), "stream effective config is not an object")
    for k, v in effective.items():
        need(type(config.get(k)) is type(v) and config.get(k) == v,
             "stream effective config mismatch: " + k)
    for k in FORBIDDEN_STREAM_FEATURES:
        need(not config.get(k, False), "Unexpected enabled stream feature: " + k)
    for k in STREAM_RELATIONSHIPS:
        need(not config.get(k), "Unexpected stream relationship: " + k)


def precreate(root, deadline):
    wire_path = trusted_file(Path(__file__).parent / "jetstream-create-wire.json")
    payload = wire_path.read_bytes()
    need(hashlib.sha256(payload).hexdigest() == CREATE_WIRE_SHA, "frozen CREATE wire SHA mismatch")
    wire = json.loads(payload)
    need(isinstance(wire, dict), "frozen CREATE wire is not an object")
    # Same complete EFFECTIVE transformation as reviewed jetstream-stdlib.py:21.
    effective = dict(wire, max_consumers=-1, max_msgs=-1, max_bytes=-1,
                     max_msgs_per_subject=-1, num_replicas=1, max_msg_size=-1)
    created = js_api("$JS.API.STREAM.CREATE.SECURE_TRANSFER", payload, deadline)
    validate_effective_stream(created["config"], effective)
    info = js_api("$JS.API.STREAM.INFO.SECURE_TRANSFER", {}, deadline)
    validate_effective_stream(info["config"], effective)
    write_json(root / "precreate.json", {"utc": utc(), "create": created, "info": info,
                                       "config": wire, "create_wire_sha256": CREATE_WIRE_SHA,
                                       "api_client_closed": True})


def classify(root, code, matches):
    if code == 124:
        return "budget_exceeded"
    log = (root / "coordinator.log").read_text(encoding="utf-8", errors="replace")
    if "runtime invariant violation" in log:
        late = set()
        if "final verification set with only" in log:
            state = read_json(root / "checkpoint.json").get("state", {})
            failed = {int(k) for k, c in state.get("Chunks", {}).items() if c.get("State") == "failed"}
            ledger = read_json(root / "received.bin.ledger.json")
            accepted = {int(k) for s in ledger.get("sessions", {}).values()
                        for k in s.get("completed", {})}
            stale = {int(k) for k in re.findall(r"STALE/FAILED result ignored chunk=(\d+) ", log)}
            late = failed & accepted & stale
        return "coordinator_invariant_late_redelivery" if late else "coordinator_invariant_other"
    return "output_mismatch" if code == 0 and matches is not True else "coordinator_exit_" + str(code)


def validate_run_json(data):
    need(set(data) == set(RUN_KEYS), "exact 23-field metadata contract violated")
    strings = set(RUN_KEYS) - {"received_matches_source", "repetition", "seed", "budget_seconds",
                             "coordinator_exit_code", "file_size_mb", "chunk_size_kb", "ground_truth", "fault"}
    need(all(isinstance(data[k], str) for k in strings), "metadata string field type")
    for k in ("repetition", "seed", "budget_seconds", "coordinator_exit_code", "file_size_mb", "chunk_size_kb"):
        need(type(data[k]) is int, "metadata integer field type: " + k)
    need(data["received_matches_source"] is None or type(data["received_matches_source"]) is bool,
         "metadata boolean/null type")
    need(data["outcome"] in ("PASS", "FAIL", "INCOMPLETE") and data["startup"] == "gate"
         and data["transport"] == "jetstream" and data["file_size_mb"] in (64, 256, 1024)  # S2 sizes
         and data["chunk_size_kb"] in (64, 256, 1024, 4096) and isinstance(data["ground_truth"], dict),
         "metadata required values")
    need(data["fault"] is None or isinstance(data["fault"], dict), "fault object/null")


def verify_b_delivery(directory):
    need(sha(trusted_file(Path(directory) / "A-SHA256SUMS")) == A_MANIFEST_SHA
         and sha(trusted_file(Path(directory) / "A-static-review.json")) == A_REPORT_SHA,
         "reviewed A revision changed")
    verify_delivery(directory)  # Exact reviewed A manifest is pinned.
    expected = {"dc_support.py", "bound_exec.py", "dc_single.py", "sg_reconcile.py",
                "B-README.md", "B-CROSSWALK.md", "check-B.ps1", "jetstream-create-wire.json",
                "A-SHA256SUMS", "A-static-review.json"}
    seen = set()
    for line in trusted_file(Path(directory) / "B-SHA256SUMS").read_text().splitlines():
        digest, member = line.split("  ", 1)
        need(re.fullmatch("[a-f0-9]{64}", digest) and re.fullmatch("[A-Za-z0-9_.-]+", member),
             "unsafe B manifest member")
        need(member in expected and member not in seen, "unexpected/duplicate B manifest member")
        seen.add(member)
        need(sha(trusted_file(Path(directory) / member)) == digest, "B member SHA mismatch")
    need(seen == expected, "B manifest missing reviewed member")
