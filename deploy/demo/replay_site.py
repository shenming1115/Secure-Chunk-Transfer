"""Offline static recording build and fail-closed whole-site publication scan.

Only explicit source assets and the public recording schema enter the output.
The common session renderer is compiled by replacing bounded live adapters;
the normal embedded panel is not given a public-access mode.
"""
import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import uuid
import urllib.parse


class SiteError(ValueError):
    def __init__(self, message, scan_report=None):
        super().__init__(message)
        self.scan_report = scan_report


def need(condition, message):
    if not condition:
        raise SiteError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def failed_scan(findings, files_scanned=0, total_bytes=0):
    return {"schema": "capstone-publication-scan-v1", "exit_code": 20,
            "files_scanned": files_scanned, "total_bytes": total_bytes,
            "findings": findings, "all_files_scanned": False,
            "deployable_artifact_created": False}


def encoded(value):
    return (json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode()


def _pairs(rows):
    value = {}
    for key, item in rows:
        need(key not in value, "duplicate public JSON field")
        value[key] = item
    return value


def decode(data):
    try:
        return json.loads(data, object_pairs_hook=_pairs,
                          parse_constant=lambda value: (_ for _ in ()).throw(SiteError("nonfinite public JSON")))
    except (UnicodeError, ValueError, RecursionError) as error:
        raise SiteError("invalid public JSON") from error


def plain(path, directory=False, missing=False):
    path = Path(os.path.abspath(path))
    for parent in (path, *path.parents):
        if not parent.exists():
            need(missing, "required public path missing")
            continue
        info = parent.lstat()
        need(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400,
             "linked or reparse public path rejected")
    if path.exists():
        need(path.is_dir() if directory else path.is_file(), "public path type mismatch")
    else:
        need(missing, "required public path missing")
    return path


def read(path, limit=48 << 20):
    path = plain(path)
    before = path.stat()
    need(before.st_nlink == 1 and before.st_size <= limit, "linked or oversized public artifact")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    current = path.stat()
    need(len(data) <= limit and os.path.samestat(before, opened) and os.path.samestat(before, current)
         and (before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns)
         and (before.st_size, before.st_mtime_ns) == (current.st_size, current.st_mtime_ns),
         "public artifact changed while reading")
    return data


ID = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}")
HEX = re.compile(r"[0-9a-f]{64}|[0-9a-f]{128}")
ENTRY_FIELDS = {"id", "title", "description", "date", "receivers", "verified", "total", "result"}
ENTRY_ORDER_FIELDS = {"kind", "order"}
ROOT_FILES = {"index.html", "replay.html", "session.js", "session.css", "session-topology.css",
              "session-topology.js", "session-topology-model.js", "session-view-model.js", "session-icon.svg",
              "session-public-replay.js", "session-catalog.js", "session-catalog.css", "_headers",
              "PUBLICATION-SHA256SUMS", "vendor/three/three.module.js", "vendor/three/three.core.js",
              "vendor/three/LICENSE", "vendor/three/SHA256SUMS", "config.json", "404.html"}
DATA_FILES = {"snapshot.json", "events.jsonl", "export-attestation.json"}
PUBLIC_KEYS = set("""schema algorithm scenarios id title description kind order date receivers os verified total result mode session_id observed_at started_at ended_at integrity lane_count lanes agents timeline markers events attempts diagnostics diagnostic_rules warnings receiver_status fault_effective chain_status mac_status first_break_line lines bytes truncated sequence timestamp lane_id agent_id chunk_index attempt type status reason duration_ms expired os_detail state completed rejected failed pending requeue final_hash source security_trust operational_reliability history transitions evidence counts assigned_at result_at event_sequences code message lane_ids statement public_key signature previous_hash payload event_hash original_chain original_mac event_count first_hash last_hash verified_at derived_first_hash derived_last_hash snapshot_sha256 derived_event_count file size_bytes total_chunks blake3 provenance""".split())
PUBLIC_CODES = set("""active paused verified failed healthy deprioritized quarantined quarantine probation pending completed rejected stale timeout timed_out assigned unknown ready resumed stopped unavailable expired not_recorded unrouted hash_mismatch write_failed receiver_unreachable chunks_exhausted_attempts runtime_invariant_failed healthy_registered healthy_available healthy_preferred adaptive_security_evidence_threshold adaptive_operational_evidence_threshold adaptive_security_recovery adaptive_operational_recovery adaptive_probation_complete lease_expired lease_timeout late_result late_result_rejected stale_assignment stale_result stale_attempt stale_lease attempt_expired invalid_receipt invalid_receipt_signature invalid_signature invalid_mac invalid_hash no_eligible_agent no_agents no_eligible_agents receiver_probe_failed receiver_paused receiver_recovered receiver_verified final_verified complete all_chunks_completed max_attempts_exhausted agent_unavailable agent_quarantined agent_deprioritized final_status_unavailable final_hash_mismatch temporary_limit unsupported agent_identity_unknown operator_fault_receipt network_timeout upload_failed request_failed shared_network_degraded session_finalized attempts_exhausted""".split())


def allowed_count_code(value):
    if value in PUBLIC_CODES:
        return True
    for prefix in ("rejected:", "failed:", "security_evidence:", "operational_evidence:", "security_failure_during_probation:"):
        if value.startswith(prefix) and value[len(prefix):] in PUBLIC_CODES:
            return True
    return False


ROLE_FIELDS = {
    "catalog": {"schema", "scenarios"},
    "entry": ENTRY_FIELDS | ENTRY_ORDER_FIELDS,
    "receiver": {"id", "os"},
    "snapshot": set("mode session_id observed_at started_at ended_at integrity verified lane_count lanes agents timeline markers events attempts diagnostics diagnostic_rules warnings receiver_status fault_effective".split()),
    "integrity": set("chain_status mac_status first_break_line lines bytes truncated".split()),
    "lane": set("id os os_detail state reason completed rejected failed pending requeue total verified final_hash duration_ms started_at ended_at source".split()),
    "agent": set("id state security_trust operational_reliability history transitions evidence".split()),
    "trust": set("timestamp security_trust operational_reliability source sequence state".split()),
    "event": set("sequence timestamp lane_id agent_id chunk_index attempt type status reason duration_ms expired".split()),
    "bucket": {"timestamp", "lane_id", "counts"},
    "attempt": set("lane_id chunk_index attempt agent_id assigned_at result_at duration_ms status reason expired event_sequences".split()),
    "diagnostic": {"code", "message", "lane_ids", "agent_id", "sequence"},
    "rule": {"code", "description"},
    "attestation": {"schema", "algorithm", "statement", "public_key", "signature"},
    "claims": set("schema algorithm original_chain original_mac event_count first_hash last_hash verified_at derived_first_hash derived_last_hash snapshot_sha256 derived_event_count file provenance".split()),
    "file": {"size_bytes", "total_chunks", "blake3"},
    "record": {"sequence", "previous_hash", "payload", "event_hash"},
}
CHILD_ROLES = {"scenarios": "entry", "receivers": "receiver", "integrity": "integrity", "lanes": "lane", "agents": "agent",
               "history": "trust", "transitions": "event", "timeline": "bucket", "markers": "event", "events": "event",
               "attempts": "attempt", "diagnostics": "diagnostic", "diagnostic_rules": "rule", "file": "file"}
ARRAY_FIELDS = set("scenarios receivers lanes agents history transitions timeline markers events attempts diagnostics diagnostic_rules warnings lane_ids event_sequences".split())
OBJECT_FIELDS = {"integrity", "evidence", "counts", "file"}
PUBLIC_STATES = set("active paused verified failed healthy deprioritized quarantined quarantine probation pending completed rejected stale timeout timed_out assigned unknown ready resumed stopped unavailable expired not_recorded".split())
PUBLIC_TYPES = set("multi_receiver_session assignment result timeout unrouted_result agent_state_transition quarantine agent_trust_snapshot receiver_lane_final receiver_lane_paused receiver_lane_resumed multi_receiver_final shared_network_degraded fault_started fault_completed agent_identity_rejection capability_rejection scheduler_wait heartbeat session_started session_final agent_registered event_not_recorded".split())
PUBLIC_SOURCES = set("events checkpoint assignment_decision decision_candidate state_transition trust_snapshot public_export".split())
DIAGNOSTIC_TEXT = {
    "receiver_write_failed": {"Receiver storage or resource rejection may be present. Consider checking the Receiver resource budget."},
    "matching_failure_boundary": {"A limit that grows with transfer size may explain repeated rejection at the same completed-chunk count. Consider checking resource budgets alongside network evidence."},
    "failure_before_fault": {"Failure evidence predates fault injection, so an independent cause may be present. Consider inspecting events before the injection."},
    "concentrated_expiry": {"Lease expiries or stale results may concentrate on this agent. Consider comparing upload durations and Receiver state in this interval.",
                            "Lease expiries or stale results may concentrate within a ten-second interval. Consider comparing agent and Receiver state during that interval."},
    "prolonged_deprioritization": {"Sustained operational degradation may explain prolonged deprioritization without an observed quarantine. Consider inspecting state transitions and evidence types."},
}
RULE_TEXT = {
    "receiver_write_failed": "At least 10 write_failed results in one lane.",
    "matching_failure_boundary": "Two or more lanes start repeated write_failed results at the same positive completed-chunk count.",
    "failure_before_fault": "A lane has failure evidence before the recorded fault injection starts.",
    "concentrated_expiry": "At least three lease expiries or stale results concentrate on an agent or within a ten-second window.",
    "prolonged_deprioritization": "An agent remains deprioritized for at least 30 seconds without an observed quarantine.",
}
PUBLIC_WARNINGS = {"public_projection_derived_chain", "original_authentication_checked_at_export", "export_statement_is_self_signed_not_independent_identity"}
TIME_FIELDS = set("observed_at started_at ended_at timestamp assigned_at result_at verified_at".split())
DIGEST_FIELDS = set("final_hash first_hash last_hash derived_first_hash derived_last_hash snapshot_sha256 blake3 event_hash".split())


def _public_scalar(value, role, field):
    if field in {"title", "description"} and role == "entry":
        need(isinstance(value, str), "public recording label must be text")
    elif field == "kind" and role == "entry":
        need(value in {"demo", "debugging-case"}, "invalid recording kind")
    elif field == "order" and role == "entry":
        need(type(value) is int and 0 <= value <= 3, "invalid narrative order")
    elif field == "id":
        allowed = {"r1", "r2", "r3"} if role in {"lane", "receiver"} else {"a1", "a2", "a3", "a4"}
        need(isinstance(value, str) and (bool(ID.fullmatch(value)) if role == "entry" else value in allowed), "nonpublic identity")
    elif field in {"lane_id", "lane_ids"}:
        need(value in {"", "r1", "r2", "r3"}, "nonpublic Receiver identity")
    elif field == "agent_id":
        need(value in {"", "a1", "a2", "a3", "a4"}, "nonpublic agent identity")
    elif field == "session_id":
        need(value == "recorded-session", "nonpublic session identity")
    elif field == "os":
        need(value in {"linux", "windows", "not_recorded"}, "nonpublic OS metadata")
    elif field == "os_detail":
        need(value == "", "private OS detail must be removed")
    elif field in {"state", "status"}:
        need(value == "" or value in PUBLIC_STATES, "unknown public state")
    elif field == "reason":
        need(value == "" or isinstance(value, str) and allowed_count_code(value), "unknown public reason")
    elif field == "type":
        need(value in PUBLIC_TYPES, "unknown public event type")
    elif field == "source":
        need(value in PUBLIC_SOURCES, "unknown public observation source")
    elif field == "mode":
        need(value == "replay", "public recording cannot be live")
    elif field == "chain_status":
        need(value == "derived_pending_browser_verification", "unexpected public chain state")
    elif field == "mac_status":
        need(value == "verified_at_export", "unexpected export verification state")
    elif field == "original_chain":
        need(value == "verified", "original chain was not verified")
    elif field == "original_mac":
        need(value == "verified_at_export", "original authentication was not verified")
    elif field == "algorithm":
        need(value == "ECDSA_P256_SHA256", "unsupported public proof algorithm")
    elif field == "provenance":
        need(value == "self_signed_export_statement_not_independent_identity", "unsupported public provenance")
    elif field == "schema":
        need(value == {"catalog": "capstone-replay-index-v1", "attestation": "capstone-replay-attestation-v1", "claims": "capstone-replay-claims-v1"}.get(role), "unknown public schema")
    elif field in TIME_FIELDS:
        need(isinstance(value, str) and len(value) <= 40, "invalid public timestamp")
        try:
            need(dt.datetime.fromisoformat(value.replace("Z", "+00:00")).tzinfo is not None, "public timestamp has no timezone")
        except ValueError as error:
            raise SiteError("invalid public timestamp") from error
    elif field in DIGEST_FIELDS or field == "previous_hash":
        need(isinstance(value, str) and (value == "" and field in {"final_hash", "previous_hash"} or bool(re.fullmatch(r"[0-9a-f]{64}", value))), "invalid public digest")
    elif field == "public_key":
        need(isinstance(value, str) and bool(re.fullmatch(r"04[0-9a-f]{128}", value)), "invalid public verification key")
    elif field == "signature":
        need(isinstance(value, str) and bool(re.fullmatch(r"[0-9a-f]{128}", value)), "invalid public statement signature")
    elif field == "warnings":
        need(value in PUBLIC_WARNINGS, "unknown public warning")
    elif field == "code":
        need(value in DIAGNOSTIC_TEXT, "unknown public diagnostic")
    elif field == "result":
        need(value in {"all_verified", "receiver_unreachable", "storage_limit", "recorded_failure"}, "invalid recording outcome")
    elif field == "date":
        need(isinstance(value, str) and bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", value)), "invalid public recording date")
    elif field in {"security_trust", "operational_reliability"}:
        need(value is None or type(value) in {int, float} and 0 <= value <= 1, "invalid public trust observation")
    elif field == "chunk_index" and value is None:
        pass
    elif field in {"expired", "truncated", "fault_effective"} or field == "verified" and role == "lane":
        need(type(value) is bool, "invalid public flag")
    elif isinstance(value, str):
        need(False, "unlisted public text field")
    else:
        need(type(value) is int and 0 <= value <= (1 << 53) - 1, "invalid public counter")


def validate_public_json(value, depth=0, name="data/decoded/snapshot.json", field="", role=None):
    need(depth <= 64, "public JSON depth limit")
    if role is None:
        role = "catalog" if name == "data/index.json" else "attestation" if name.endswith("/export-attestation.json") else "record" if name.endswith("/events.jsonl") else "snapshot"
    if isinstance(value, dict):
        if field in {"evidence", "counts"}:
            need(all(allowed_count_code(key) and type(item) is int and 0 <= item <= (1 << 53) - 1 for key, item in value.items()), "invalid public evidence counter")
            return
        need(role in ROLE_FIELDS and set(value) <= ROLE_FIELDS[role], "unknown contextual public JSON field")
        if role == "diagnostic":
            need(value.get("message") in DIAGNOSTIC_TEXT.get(value.get("code"), set()), "unlisted public diagnostic text")
        if role == "rule":
            need(value.get("description") == RULE_TEXT.get(value.get("code")) and value.get("code") in RULE_TEXT, "unlisted public rule description")
        for key, item in value.items():
            if key in ARRAY_FIELDS:
                need(isinstance(item, list), "public array type mismatch")
            elif key in OBJECT_FIELDS:
                need(isinstance(item, dict), "public object type mismatch")
            elif key != "receiver_status":
                need(not isinstance(item, (dict, list)), "public scalar type mismatch")
            if key in {"statement", "payload"}:
                need(isinstance(item, str), "public encoded object must be text")
                validate_public_json(decode(item), depth + 1, name, key, "claims" if key == "statement" else "event")
            elif key == "receiver_status":
                need(item is None or item == [], "public recording cannot contain receiver connections")
            elif key in {"message", "description"} and role in {"diagnostic", "rule"}:
                continue  # Matched the fixed rule text above, never raw prose.
            else:
                validate_public_json(item, depth + 1, name, key, CHILD_ROLES.get(key, role))
    elif isinstance(value, list):
        need(len(value) <= 20000, "public JSON array limit")
        for item in value:
            validate_public_json(item, depth + 1, name, field, role)
    elif isinstance(value, str):
        need(len(value) <= 1 << 20, "public text limit")
        # Scan decoded strings too, so JSON escapes cannot disguise an IP,
        # account name, path or private marker. The sole long-hex allowance
        # remains a correctly encoded proof field in its exact filename.
        wrapper = {field: value} if field in {"signature", "public_key"} and name.endswith("/export-attestation.json") else {"description": value}
        need(not content_findings(encoded(wrapper), name), "decoded public text failed publication scan")
        _public_scalar(value, role, field)
    else:
        need(value is None or type(value) in {int, float, bool}, "invalid public JSON value")
        _public_scalar(value, role, field)


def validate_index(value):
    need(isinstance(value, dict) and set(value) == {"schema", "scenarios"}
         and value["schema"] == "capstone-replay-index-v1", "invalid public recording index")
    rows = value["scenarios"]
    need(isinstance(rows, list) and len(rows) <= 32, "public recording count limit")
    seen = set()
    for row in rows:
        need(isinstance(row, dict) and set(row) in (ENTRY_FIELDS, ENTRY_FIELDS | ENTRY_ORDER_FIELDS) and isinstance(row["id"], str)
             and ID.fullmatch(row["id"]) and row["id"] not in seen, "invalid or duplicate recording entry")
        seen.add(row["id"])
        need(isinstance(row["title"], str) and 0 < len(row["title"]) <= 160
             and isinstance(row["description"], str) and len(row["description"]) <= 600
             and isinstance(row["date"], str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", row["date"]),
             "invalid recording label")
        need(type(row["verified"]) is int and type(row["total"]) is int and row["total"] == 3
             and 0 <= row["verified"] <= 3 and row["result"] in
             {"all_verified", "receiver_unreachable", "storage_limit", "recorded_failure"}, "invalid recording outcome")
        receivers = row["receivers"]
        need(isinstance(receivers, list) and len(receivers) == 3
             and {r.get("id") for r in receivers if isinstance(r, dict)} == {"r1", "r2", "r3"}, "invalid public Receiver list")
        need(all(set(r) == {"id", "os"} and r["os"] in {"linux", "windows", "not_recorded"} for r in receivers),
             "invalid public Receiver metadata")
        if "kind" in row:
            need(isinstance(row["kind"], str) and row["kind"] in {"demo", "debugging-case"} and type(row["order"]) is int and 0 <= row["order"] <= 3,
                 "invalid recording kind or narrative order")
            need((row["kind"] == "debugging-case") == (row["order"] == 3), "debugging cases must follow demonstrations")
    return rows


def narrative_metadata(snapshot, kind=None, order=None):
    """Legacy classification uses recorded public results, never private IDs."""
    inferred = 0
    if any(lane.get("reason") == "receiver_unreachable" for lane in snapshot.get("lanes", [])):
        inferred = 2
    elif any(item.get("code") == "receiver_write_failed" for item in snapshot.get("diagnostics", [])):
        inferred = 3
    elif any(agent.get("state") in {"quarantine", "quarantined"} for agent in snapshot.get("agents", [])):
        inferred = 1
    if order is None:
        order = 3 if kind == "debugging-case" else inferred
    if kind is None:
        kind = "debugging-case" if order == 3 else "demo"
    need(isinstance(kind, str) and kind in {"demo", "debugging-case"} and type(order) is int and 0 <= order <= 3
         and (kind == "debugging-case") == (order == 3), "invalid public narrative metadata")
    return kind, order


def validate_config(value):
    """Only explicitly public HTTPS document links are configurable."""
    need(isinstance(value, dict) and set(value) == {"schema", "report_url", "source_url"}
         and value["schema"] == "capstone-replay-site-config-v1", "invalid public site configuration")
    for name in ("report_url", "source_url"):
        url = value[name]
        need(isinstance(url, str) and len(url) <= 400, "invalid public document URL")
        if not url:
            continue
        need(not content_findings(encoded({name: url}), "config.json"), "public URL failed publication scan")
        try:
            parsed = urllib.parse.urlsplit(url)
            need(parsed.scheme == "https" and parsed.netloc == parsed.hostname and parsed.port is None
                 and not parsed.username and not parsed.password and not parsed.query and not parsed.fragment,
                 "public document URL must be a plain HTTPS address")
            host = parsed.hostname or ""
            need(len(host) <= 253 and re.fullmatch(r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}", host),
                 "public document URL requires a DNS name")
            try:
                ipaddress.ip_address(host)
            except ValueError:
                pass
            else:
                raise SiteError("public document URL cannot contain an address")
            decoded = urllib.parse.unquote(url)
            need(not content_findings(encoded({name: decoded}), "config.json"), "decoded public URL failed publication scan")
            need(all(ord(char) >= 33 and ord(char) < 127 for char in url) and "\\" not in url,
                 "public document URL contains invalid characters")
        except ValueError as error:
            raise SiteError("invalid public document URL") from error
    return value


# This is a content scan, not just a filename check. Every deployed byte is
# examined, including third-party code, license text and every JSONL payload.
# Exact schema-bound hexadecimal proof fields are permitted; base64 is not.
FORBIDDEN = [("sensitive_literal", re.compile(r"192\.0\.2\.|198\.51\.100\.|AS64500|/root/|C:(?:\\|/)|capdemo|PRIVATE\s+KEY|secret|token", re.I)),
             ("base64_like", re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{80,}={0,2}(?![A-Za-z0-9+/_-])"))]
IP_CANDIDATE = re.compile(r"(?<![\w])(?:\d{1,3}\.){3}\d{1,3}(?![\w])|(?<![A-Za-z0-9])(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F:.]{0,39}(?![A-Za-z0-9])")


VENDOR_URL_EXCEPTION = {
    "file": "vendor/three/three.core.js",
    "file_sha256": "9edde002b066a9a05676a6127f67735b62baf399bdea529f2f7e31657da769e6",
    "match_sha256": "ac8128c9c179ca0eb78f40005dad3c8716e07a3898721275ecf9275e50312f02",
    "line_sha256": "e630631f16d58b09908bdc1fb322a56df0eb97e81f247eed695938bf20337f53",
}
VENDOR_URL_EXCEPTIONS = (VENDOR_URL_EXCEPTION, *(
    {"file": VENDOR_URL_EXCEPTION["file"], "file_sha256": VENDOR_URL_EXCEPTION["file_sha256"],
     "match_sha256": match_hash, "line_sha256": line_hash}
    for match_hash, line_hash in (
        ("37232c22d4674043d967c3fd20dd91eda51dd7851f35f0db3afa2e96aa04c920", "940dfcd1c1fbd63b5ed7873283e462cd0a52000049068d63bd2ab1bcbed2336d"),
        ("0fbaddb7b9214ea395643221a068776b835ecd267f58a75e231a2b2ccb0b0848", "4f632a18d35824c31c36cc751ef68cfbe5eb6b2bfe7610728d5ee0a1f67ad5f0"),
        ("ae0b53029f18092a45abf33f99b42f14041d1c3a92a66586ab7aa79db0339ef9", "1a0eaeea0f956c3439433c88bde3f921498dab56f489f066373f1060344545d9"),
        ("7289854162ea673c71b76c3b487d72eab32ec910ca1fecdaf0fbade4b77a4478", "073b5cee5ed851e41b030ad857457744aaf8d877492cf853485f2a4ebd3cc0e4"),
    )
))


def content_findings(data, name, exceptions=None):
    findings = []
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeError:
        return [{"file": name, "kind": "non_utf8_artifact"}]
    for label, pattern in FORBIDDEN:
        for match in pattern.finditer(text):
            # SHA-256 and P-256 proof fields are lowercase hex, never a general
            # base64 exception. The same value in arbitrary JS/fields fails.
            if label == "base64_like":
                if name.startswith("data/") and name.endswith("/export-attestation.json") and re.fullmatch(r"(?:[0-9a-f]{128}|04[0-9a-f]{128})", match.group(0)):
                    attestation = decode(data)
                    if isinstance(attestation, dict) and ((re.fullmatch(r"[0-9a-f]{128}", match.group(0)) and attestation.get("signature") == match.group(0))
                        or (re.fullmatch(r"04[0-9a-f]{128}", match.group(0)) and attestation.get("public_key") == match.group(0))):
                        continue
                if name == VENDOR_URL_EXCEPTION["file"] and digest(data) == VENDOR_URL_EXCEPTION["file_sha256"]:
                    line_number = text.count("\n", 0, match.start()) + 1
                    line = text.splitlines()[line_number - 1]
                    reviewed = next((item for item in VENDOR_URL_EXCEPTIONS
                                     if digest(match.group(0).encode()) == item["match_sha256"]
                                     and digest(line.encode()) == item["line_sha256"]), None)
                    if reviewed is not None:
                        if exceptions is not None:
                            exceptions.append({"file": name, "line": line_number, "kind": "reviewed_upstream_reference_URL_not_encoded_data", **reviewed})
                        continue
            findings.append({"file": name, "kind": label, "line": text.count("\n", 0, match.start()) + 1})
    for match in IP_CANDIDATE.finditer(text):
        try:
            ipaddress.ip_address(match.group(0))
        except ValueError:
            continue
        findings.append({"file": name, "kind": "IP_address", "line": text.count("\n", 0, match.start()) + 1})
    if name.startswith("data/"):
        for match in re.finditer(r'''(?:^|[\s"'])/(?!/)[A-Za-z0-9._-]+(?:/[A-Za-z0-9._ -]+)+|[A-Za-z]:[\\/]|\\\\[A-Za-z0-9_.-]+\\''', text):
            findings.append({"file": name, "kind": "absolute_path", "line": text.count("\n", 0, match.start()) + 1})
        for label, pattern in (
            ("hostname", r"(?<![\w.-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}(?![\w.-])"),
            ("account_name", r"(?<![\w.-])[\w.-]{1,64}\\{1,2}[\w .-]{1,64}"),
        ):
            for match in re.finditer(pattern, text):
                findings.append({"file": name, "kind": label, "line": text.count("\n", 0, match.start()) + 1})
    return findings


def public_data(data_source):
    root = plain(data_source, directory=True)
    index_data = read(root / "index.json", 1 << 20)
    rows = validate_index(decode(index_data))
    expected = {"index.json", *(row["id"] + "/" + file for row in rows for file in DATA_FILES)}
    actual = set()
    for path in root.rglob("*"):
        plain(path, directory=path.is_dir())
        if path.is_file():
            actual.add(path.relative_to(root).as_posix())
    if actual != expected:
        findings = [{"file": "data/" + name, "kind": "filename_not_allowlisted"} for name in sorted(actual - expected)]
        findings.extend({"file": "data/" + name, "kind": "missing_public_file"} for name in sorted(expected - actual))
        raise SiteError("public recording members differ from the exact whitelist", failed_scan(findings))
    result = {"data/" + name: read(root / name) for name in sorted(expected)}
    catalog = decode(index_data)
    for row in catalog["scenarios"]:
        snapshot = decode(result["data/" + row["id"] + "/snapshot.json"])
        kind, order = narrative_metadata(snapshot, row.get("kind"), row.get("order"))
        row.update(kind=kind, order=order)
    catalog["scenarios"].sort(key=lambda row: (row["order"], row["id"]))
    result["data/index.json"] = encoded(catalog)
    findings = []
    for name, value in result.items():
        findings.extend(content_findings(value, name))
        try:
            if name.endswith(".jsonl"):
                need(value and value.endswith(b"\n") and len(value.splitlines()) <= 20000, "incomplete public event lines")
                for line in value.splitlines():
                    need(line, "empty public event line")
                    validate_public_json(decode(line), name=name)
            else:
                validate_public_json(decode(value), name=name)
        except SiteError:
            findings.append({"file": name, "kind": "public_JSON_schema_or_decoded_text_rejected"})
    if findings:
        raise SiteError("publication scan rejected public data", failed_scan(findings, len(result), sum(map(len, result.values()))))
    return result


def scan_site(path):
    root = plain(path, directory=True)
    findings, files, total, exceptions = [], {}, 0, []
    try:
        data = public_data(root / "data")
        allowed = ROOT_FILES | set(data)
    except SiteError as error:
        findings.extend(error.scan_report["findings"] if error.scan_report else [{"file": "data/", "kind": "data_schema_or_member_rejected"}])
        allowed = ROOT_FILES
    actual = set()
    for item in root.rglob("*"):
        name = item.relative_to(root).as_posix()
        try:
            plain(item, directory=item.is_dir())
            if item.is_dir():
                need(name in {"vendor", "vendor/three", "data"} or name.startswith("data/") and "/" not in name[5:] and ID.fullmatch(name[5:]), "unlisted public directory")
                continue
            actual.add(name)
            if name not in allowed:
                findings.append({"file": name, "kind": "filename_not_allowlisted"})
            value = read(item)
            total += len(value)
            files[name] = {"bytes": len(value), "sha256": digest(value)}
            findings.extend(content_findings(value, name, exceptions))
            if name == "config.json":
                try:
                    validate_config(decode(value))
                except SiteError:
                    findings.append({"file": name, "kind": "public_config_schema_or_URL_rejected"})
        except (SiteError, OSError):
            findings.append({"file": name, "kind": "unsafe_public_path"})
    for missing in sorted(allowed - actual):
        findings.append({"file": missing, "kind": "missing_public_file"})
    return {"schema": "capstone-publication-scan-v1", "exit_code": 0 if not findings else 20,
            "files_scanned": len(files), "total_bytes": total, "findings": findings,
            "code_exceptions": exceptions, "all_files_scanned": True, "files": files}


STATIC_TRANSPORT = r'''
  let publicProof = null;
  async function refresh() {
    if (state.refreshing || state.snapshot) return;
    state.refreshing = true;
    try {
      const id = new URLSearchParams(location.search).get("scenario");
      const record = await loadPublicReplay(id, (percent) => set("boot-message", `Verifying derived event chain · ${percent}%`));
      const data = record.snapshot; publicProof = record;
      document.body.dataset.recordingTitle = record.entry.title;
      for (const key of ["lanes", "agents", "events", "timeline", "markers", "attempts", "diagnostics", "diagnostic_rules", "warnings", "receiver_status"]) data[key] = list(data[key]);
      state.snapshot = data; state.initialAuthCheck = false;
      state.index = buildEventIndex(data.events); metrics.loaded_event_count = data.events.length; metrics.data_revision++;
      $("boot-loading").hidden = true; $("app-view").hidden = false;
      set("recording-title", record.entry.title);
      set("recording-description", record.entry.description);
      set("recording-date", `Recorded replay of a real run on ${record.entry.date}. Not live.`);
      render(data); metrics.ready = true; metrics.first_interactive_ms = performance.now();
      set("refresh-status", "Recorded data · no active system connection");
      if (topology.extent) { topology.cursor = topology.extent.first; topology.follow = false; topology.playing = !topology.reduced.matches && topology.mode === "3d"; topology.lastFrame = 0; topology.dirty = true; topology.paint(); }
      window.transferPublicReplayMetrics = () => ({ ready: metrics.ready, derived_events: publicProof.derived_events, signature: publicProof.attestation_signature, first_interactive_ms: metrics.first_interactive_ms, at_export: publicProof.claims.original_mac });
    } catch {
      $("boot-loading").hidden = true; $("app-view").hidden = false;
      $("session-error").hidden = false;
      set("session-error-detail", "This public recording could not be verified. No verified result is displayed. Return to the recording list.");
      document.querySelectorAll(".view-panel").forEach((panel) => { panel.hidden = true; });
      set("integrity-toggle", "Verification failed"); $("integrity-toggle").classList.add("broken");
    } finally { state.refreshing = false; }
  }
'''
STATIC_INTEGRITY = r'''
  function renderIntegrity(data) {
    const verified = publicProof?.attestation_signature === "verified";
    text($("integrity-toggle"), verified ? "Derived chain verified in browser · MAC verified at export time" : "Verifying recording");
    $("integrity-toggle").className = `integrity-toggle ${verified ? "verified" : "pending"}`;
    set("integrity-title", "Public derived recording");
    set("chain-badge", verified ? "Derived chain: verified in browser" : "Derived chain: not verified");
    set("mac-badge", verified ? "MAC: verified at export time" : "MAC: not verified here");
    set("integrity-detail", "Event chain verified in browser · MAC verified at export time. The browser verifies the sanitized derived chain and the self-signed export statement, not the original authenticated stream. The statement is not an independently trusted identity.");
    keyed($("warning-list"), data.warnings, (x) => x, () => el("li", "read-warning"), (node, value) => text(node, warningLabels[value] || `Read warning: ${value}`));
  }
'''


def replace_region(source, name, replacement):
    begin, end = f"/* static-live-{name}:start */", f"/* static-live-{name}:end */"
    need(source.count(begin) == source.count(end) == 1, "shared renderer adapter boundary changed")
    first, rest = source.split(begin)
    discarded, last = rest.split(end)
    need(discarded.strip(), "empty shared renderer adapter boundary")
    return first + replacement + last


def compile_renderer(source):
    result = source
    for region, replacement in (("state", ""), ("transport", STATIC_TRANSPORT), ("integrity", STATIC_INTEGRITY),
                                ("mode", 'set("mode-badge", "RECORDED");'),
                                ("actions", 'on("session-id-copy", "click", () => { if (state.snapshot?.session_id) void copy(state.snapshot.session_id); });'),
                                ("poll", "readURL(); void refresh();")):
        result = replace_region(result, region, replacement)
    result = re.sub(r"^.*checkpoint_mac_not_checked_no_secret:.*\n", "", result, flags=re.M)
    # A public build must not accidentally retain any private transport branch.
    need(not re.search(r'''/api/|showLogin|loginPending|csrf|method\s*:\s*["'](?:POST|DELETE|PUT)["']|secret|token''', result, re.I),
         "private adapter survived static compilation")
    return 'import { loadPublicReplay } from "/session-public-replay.js";\n' + result


def compile_html(source):
    need(source.count('<main id="login-view"') == 1 and source.count('<div id="app-view"') == 1,
         "shared document adapter boundary changed")
    source = re.sub(r'  <main id="login-view".*?  </main>\s*', "", source, count=1, flags=re.S)
    source = source.replace('<link rel="stylesheet" href="/session-topology.css">', '<link rel="stylesheet" href="/session-topology.css">\n  <link rel="stylesheet" href="/session-catalog.css">')
    source = source.replace('aria-label="Checking local session"', 'aria-label="Verifying recorded session"').replace("Checking local access…", "Verifying public recording…")
    source = re.sub(r'<button id="logout-button"[^>]*>.*?</button>', '<a class="recording-back" href="/">All recordings</a>', source, count=1)
    source = re.sub(r'<button id="refresh-button"[^>]*>.*?</button>', "", source, count=1)
    source = re.sub(r'<button id="topology-follow"[^>]*>.*?</button>', "", source, count=1)
    source = source.replace("<body>", '<body data-public-replay="true">', 1)
    source = source.replace('<div class="page-content">', '<div class="page-content">\n        <section class="recording-notice" aria-label="Recording context"><strong id="recording-title">Recorded session</strong><span id="recording-date">Recorded replay. Not live.</span><span id="recording-description"></span></section>', 1)
    need(not re.search(r"login|/api/|secret|token|method=.post", source, re.I), "private document adapter survived static compilation")
    return source


HEADERS = """/*
  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
  Cache-Control: public, max-age=300

/data/*
  Cache-Control: no-store
"""


def _remove_owned(path, parent):
    path, parent = plain(path, directory=True), plain(parent, directory=True)
    need(path.parent == parent and path.name.startswith(".replay-build-"), "refusing unsafe temporary cleanup")
    for item in path.rglob("*"):
        plain(item, directory=item.is_dir())
    shutil.rmtree(path)


def build_lock_path(out):
    out = plain(out, directory=True, missing=True)
    return out.parent / (".replay-build-lock-" + digest(os.path.normcase(str(out)).encode())[:24])


def build_site(repo, data_source, out):
    out = plain(out, directory=True, missing=True)
    lock = build_lock_path(out)
    plain(lock.parent, directory=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(lock, flags, 0o600)
    except FileExistsError as error:
        raise SiteError("another build owns this static destination",
                        failed_scan([{"kind": "static_destination_locked"}])) from error
    report, failure = None, None
    try:
        os.write(descriptor, encoded({"pid": os.getpid(), "owner": uuid.uuid4().hex}))
        os.fsync(descriptor)
        report = _build_site_locked(repo, data_source, out)
        return report
    except BaseException as error:
        failure = getattr(error, "scan_report", None)
        raise
    finally:
        owned = os.fstat(descriptor)
        os.close(descriptor)
        try:
            current = lock.lstat()
            need(not stat.S_ISLNK(current.st_mode) and not getattr(current, "st_file_attributes", 0) & 0x400
                 and os.path.samestat(owned, current) and current.st_nlink == 1,
                 "static build lock identity changed")
            lock.unlink()
        except (OSError, SiteError) as error:
            evidence = report or failure or failed_scan([])
            evidence["exit_code"] = 20
            evidence["deployable_artifact_created"] = report is not None
            evidence["findings"].append({"kind": "static_build_lock_release_failed"})
            raise SiteError("static build lock could not be released safely", evidence) from error


def _build_site_locked(repo, data_source, out):
    repo = plain(repo, directory=True)
    out = plain(out, directory=True, missing=True)
    parent = plain(out.parent, directory=True)
    assets = repo / "internal/transferctl/consoleui/assets"
    entries = public_data(data_source)
    for name in ROOT_FILES - {"index.html", "replay.html", "404.html", "_headers", "PUBLICATION-SHA256SUMS", "config.json"}:
        entries[name] = read(assets / name)
    configuration = out / "config.json" if out.exists() and (out / "config.json").exists() else assets / "session-site-config.json"
    entries["config.json"] = encoded(validate_config(decode(read(configuration, 8192))))
    entries["404.html"] = read(assets / "session-not-found.html")
    entries["index.html"] = read(assets / "session-catalog.html")
    entries["replay.html"] = compile_html(read(assets / "session.html").decode()).encode()
    entries["session.js"] = compile_renderer(entries["session.js"].decode()).encode()
    # The public renderer has no live-follow control, but otherwise uses the
    # same topology module and numerical projector as the embedded panel.
    topology = entries["session-topology.js"].decode()
    topology = re.sub(r'^.*\$\("topology-follow"\)\.addEventListener.*\n', "", topology, flags=re.M)
    topology = topology.replace('this.snapshot.mode === "live"', "false").replace('this.snapshot.mode!=="live"', "true").replace('this.snapshot.mode==="live"', "false")
    topology = re.sub(r'\$\("topology-follow"\)\.hidden=[^;]+;\$\("topology-follow"\)\.setAttribute\([^;]+;', "", topology)
    entries["session-topology.js"] = topology.encode()
    entries["_headers"] = HEADERS.encode()
    entries["PUBLICATION-SHA256SUMS"] = "".join(f"{digest(value)}  {name}\n" for name, value in sorted(entries.items())).encode()
    stage = Path(tempfile.mkdtemp(prefix=".replay-build-stage-", dir=parent))
    backup = None
    try:
        for name, value in entries.items():
            destination = stage / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            with destination.open("xb") as stream:
                stream.write(value)
                stream.flush()
                os.fsync(stream.fileno())
        report = scan_site(stage)
        if report["exit_code"] != 0:
            report["deployable_artifact_created"] = False
            raise SiteError("whole-site publication scan failed", scan_report=report)
        # Recheck both exact endpoints before the directory move. An existing
        # build is retained until a full replacement has passed its scan.
        plain(out, directory=True, missing=True)
        if out.exists():
            for item in out.rglob("*"):
                plain(item, directory=item.is_dir())
            backup = parent / (".replay-build-backup-" + uuid.uuid4().hex)
            need(not backup.exists(), "build backup already exists")
            os.rename(out, backup)
        try:
            need(not out.exists(), "static destination appeared during publication")
            os.rename(stage, out)
        except BaseException:
            if backup is not None and not out.exists():
                os.rename(backup, out)
                backup = None
            raise
        if backup is not None:
            try:
                _remove_owned(backup, parent)
                backup = None
            except OSError:
                # The validated new artifact is already published locally.
                # Retaining a public previous build is a cleanup warning,
                # never a false claim that no artifact was produced.
                report["retained_previous_build"] = str(backup)
        report["output"] = str(out)
        return report
    finally:
        if stage.exists():
            _remove_owned(stage, parent)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-source", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--scan-only", action="store_true")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args(argv)
    repo = Path(__file__).resolve().parents[2]
    out = args.out or repo / "site"
    try:
        report = scan_site(out) if args.scan_only else build_site(repo, args.data_source or out / "data", out)
    except (OSError, SiteError) as error:
        report = getattr(error, "scan_report", None) or failed_scan([{"kind": "build_or_scan_failed"}])
    if args.report:
        with args.report.open("xb") as stream:
            stream.write(encoded(report))
    print(json.dumps(report, ensure_ascii=True))
    return report["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
