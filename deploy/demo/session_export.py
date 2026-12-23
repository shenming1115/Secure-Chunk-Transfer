"""Local public session export. No deployment imports, SSH or private-file reads."""
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tempfile
import zipfile

SCHEMA = "capstone-session-export-v1"
SCENARIO = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}")
MAX_FILES = 64
MAX_TOTAL = 96 << 20
MAX_EVENTS = 32 << 20
MAX_OTHER = 8 << 20
MAX_LINES = 20000
EVENT_FIELDS = {"timestamp", "type", "trace_id", "file_id", "file_version", "assignment_id", "receipt_id",
                "ground_truth", "session_id", "chunk_index", "attempt", "agent_id", "status", "reason",
                "duration_ms", "bytes", "metrics", "previous_event_hash", "event_hash", "audit_mac"}
CHECKPOINT_FIELDS = {"version", "file_id", "session_id", "saved_at", "state", "manifest_digest", "lifecycle", "expires_at", "checkpoint_mac"}
STATE_FIELDS = {"LastResultProvenance", "UnattributedResults", "Chunks", "Agents", "MaxAttempts", "LeaseTimeout",
                "StaleResults", "Timeouts", "Requeues", "MaxAttemptFailures", "UnattributedTimeouts", "Policy",
                "QuarantineDuration", "FinalFileVerified", "Config", "SelectionCount", "round_robin_after",
                "ProcessedResults", "NetworkFailures", "SharedNetworkDegraded", "NetworkFailureRate", "LastDecisionTrace",
                "OriginalAssignments", "RetryAttempts", "UniqueChunksRetried", "DuplicateRetriesPrevented",
                "CooldownActivations", "CorrelatedDegradationDetections", "LateResultsReceived", "LateResultsAccepted",
                "LateResultsRejected", "EligibilityRecoveries"}
PUBLIC_MANIFEST_FIELDS = {"format_version", "file_id", "file_version", "session_id", "total_file_size", "chunk_size",
                          "total_chunks", "final_file_hash", "merkle_root", "manifest_id", "verification_mode", "digest_algorithm"}


class ExportError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise ExportError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checked_scenario(value):
    require(isinstance(value, str) and SCENARIO.fullmatch(value), "invalid scenario ID")
    return value


def public_name(name, scenario):
    """Exact archive whitelist; never infer trust from an extension or directory."""
    checked_scenario(scenario)
    require(isinstance(name, str) and "\\" not in name and "\x00" not in name, "invalid public archive path")
    path = PurePosixPath(name)
    require(not path.is_absolute() and str(path) == name and all(part not in {"", ".", ".."} for part in path.parts),
            "noncanonical public archive path")
    run = "scenario-runs/" + scenario + "/"
    allowed = {run + "events.jsonl", run + "manifest.public.json",
               *(run + "coordinator-checkpoint.json." + rid for rid in ("r1", "r2", "r3")),
               "scenario-records/" + scenario + ".hosts.json", "scenario-records/" + scenario + ".receipt.json"}
    require(name in allowed, "archive entry is outside the public whitelist")
    return name


def _object(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, "duplicate public JSON field")
        result[name] = value
    return result


def decode(data):
    try:
        value = json.loads(data, object_pairs_hook=_object,
                           parse_constant=lambda value: (_ for _ in ()).throw(ExportError("nonfinite public JSON value")))
    except (UnicodeError, ValueError, RecursionError) as error:
        raise ExportError("invalid public JSON") from error
    require(isinstance(value, dict), "public JSON object required")
    return value


def reject_private(value, depth=0):
    """Check only already-selected public JSON. Never discover or open real keys."""
    require(depth <= 32, "public JSON nesting limit")
    if isinstance(value, dict):
        for key, item in value.items():
            normalized = re.sub(r"[^a-z0-9]", "", key.lower())
            # MACs and key IDs are public authenticators/identifiers. They are
            # retained byte-for-byte; no MAC secret is read or exported.
            if normalized == "keyringdigest":
                require(isinstance(item, str) and re.fullmatch(r"[0-9a-f]{64}", item),
                        "invalid public keyring digest")
            elif normalized in {"auditmac", "checkpointmac", "keyid", "agentkeyid", "senderkeyid", "receiverkeyid"}:
                pass
            elif normalized == "capabilities":
                require(item is None or (isinstance(item, list) and all(isinstance(v, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", v) for v in item)),
                        "credential-like capabilities field rejected")
            else:
                require(not any(marker in normalized for marker in ("private", "secret", "password", "passphrase", "token", "authkey", "signingkey", "datakey", "keyring", "capability")),
                        "private field in selected public artifact")
            reject_private(item, depth + 1)
    elif isinstance(value, list):
        require(len(value) <= MAX_LINES * 4, "public JSON array limit")
        for item in value:
            reject_private(item, depth + 1)
    elif isinstance(value, str):
        require("PRIVATE KEY-----" not in value and "dev-secret" not in value,
                "private material in selected public artifact")
    elif isinstance(value, float):
        require(math.isfinite(value), "nonfinite public JSON value")


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")


def safe_path(path, directory=False):
    path = Path(path).absolute()
    for ancestor in (path, *path.parents):
        info = ancestor.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400,
                "linked or reparse public path rejected")
    info = path.stat()
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode), "public path type mismatch")
    if hasattr(os, "getuid"):
        require(info.st_uid == os.getuid(), "public artifact owner mismatch")
    return path


def read_public(path, limit):
    path = safe_path(path)
    before = path.stat()
    require(before.st_nlink == 1, "hard-linked public artifact rejected")
    require(before.st_size <= limit, "public artifact exceeds size limit")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        require(os.path.samestat(before, opened), "public artifact identity changed")
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    current = path.stat()
    require(len(data) <= limit and os.path.samestat(before, current)
            and (before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns)
            and (before.st_size, before.st_mtime_ns) == (current.st_size, current.st_mtime_ns),
            "public artifact changed while reading")
    return data


def validate_events(data):
    require(data and data.endswith(b"\n"), "complete public event lines required")
    lines = data.splitlines()
    require(len(lines) <= MAX_LINES, "public event line limit")
    sessions = set()
    for line in lines:
        event = decode(line)
        require(set(event) <= EVENT_FIELDS and {"timestamp", "type"} <= set(event), "unknown public event schema")
        require(isinstance(event["timestamp"], str) and isinstance(event["type"], str), "invalid public event identity")
        try:
            when = dt.datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
        except ValueError as error:
            raise ExportError("invalid public event timestamp") from error
        require(when.tzinfo is not None and re.fullmatch(r"[a-z][a-z0-9_]{0,79}", event["type"]), "invalid public event type/timezone")
        for key, value in event.items():
            if key in {"chunk_index", "attempt", "duration_ms", "bytes"}:
                require(type(value) is int and value >= 0, "invalid public event integer")
            elif key != "metrics":
                require(isinstance(value, str) and len(value) <= 8192, "invalid public event text")
            if key in {"previous_event_hash", "event_hash", "audit_mac"}:
                require(value == "" or re.fullmatch(r"[0-9a-f]{64}", value), "invalid public event authenticator")
        require("metrics" not in event or isinstance(event["metrics"], dict), "invalid event metrics")
        reject_private(event)
        if event.get("session_id"):
            require(isinstance(event["session_id"], str), "invalid event session ID")
            sessions.add(event["session_id"])
    require(len(sessions) == 1, "exactly one event session required")
    return next(iter(sessions))


def validate_checkpoint(data, session_id):
    value = decode(data)
    require(set(value) <= CHECKPOINT_FIELDS and value.get("session_id") == session_id, "checkpoint identity/schema mismatch")
    for key in ("file_id", "saved_at", "manifest_digest", "lifecycle", "expires_at", "checkpoint_mac"):
        if key in value:
            require(isinstance(value[key], str) and len(value[key]) <= 8192, "invalid checkpoint header text")
    if "version" in value:
        require(type(value["version"]) is int and 1 <= value["version"] <= 5, "unsupported checkpoint version")
    if "checkpoint_mac" in value:
        require(re.fullmatch(r"[0-9a-f]{64}", value["checkpoint_mac"]), "invalid public checkpoint authenticator")
    state = value.get("state")
    require(isinstance(state, dict) and set(state) <= STATE_FIELDS and isinstance(state.get("Chunks"), dict)
            and isinstance(state.get("Agents"), dict), "invalid public checkpoint state")
    reject_private(value)


def manifest_header(data, session_id):
    value = decode(data)
    reject_private(value)
    require(value.get("session_id") == session_id and type(value.get("total_chunks")) is int
            and 1 <= value["total_chunks"] <= 1 << 20, "manifest identity/count mismatch")
    # Wrapped recipient data is unnecessary for observation. Only a public
    # header is emitted, explicitly without claiming to reauthenticate it.
    result = {key: item for key, item in value.items() if key in PUBLIC_MANIFEST_FIELDS}
    require(all(isinstance(item, (str, int)) and not isinstance(item, bool) for item in result.values()), "invalid public manifest header")
    return encoded(result)


def receipt_header(scenario_data, run_data, scenario):
    scenario_value = decode(scenario_data) if scenario_data is not None else {}
    run_value = decode(run_data) if run_data is not None else {}
    reject_private(scenario_value)
    reject_private(run_value)
    result = {"schema": "capstone-session-public-receipt-v1", "session_directory": scenario,
              "unsigned_operator_observation": True}
    for source in (scenario_value, run_value):
        if "fault_effective" in source:
            require(source["fault_effective"] is None or type(source["fault_effective"]) is bool, "invalid public fault state")
            result["fault_effective"] = source["fault_effective"]
        if isinstance(source.get("fault"), dict):
            result["fault"] = {key: source["fault"][key] for key in ("target_receiver", "stop_issued_utc", "stop_completed_utc")
                               if key in source["fault"]}
    if "scenario" in scenario_value:
        require(scenario_value["scenario"] in {"normal", "malicious", "kill-r3"}, "invalid public scenario kind")
        result["scenario"] = scenario_value["scenario"]
    return encoded(result)


def hosts_header(data):
    value = decode(data)
    reject_private(value)
    rows = value.get("hosts")
    require(isinstance(rows, list) and len(rows) == 3, "three public hosts required")
    result = []
    for row in rows:
        require(isinstance(row, dict) and row.get("id") in {"r1", "r2", "r3"} and row.get("os") in {"linux", "windows"},
                "invalid public host OS")
        result.append({"id": row["id"], "os": row["os"]})
    require({row["id"] for row in result} == {"r1", "r2", "r3"}, "duplicate public host ID")
    return encoded({"hosts": sorted(result, key=lambda row: row["id"])})


def publish_no_replace(temporary, output):
    if os.name == "nt":
        # Windows rename fails if the destination exists, unlike POSIX rename.
        os.rename(temporary, output)
    else:
        os.link(temporary, output, follow_symlinks=False)
        temporary.unlink()


def export_session(base, scenario, output):
    checked_scenario(scenario)
    base = safe_path(base, directory=True)
    scene = safe_path(base / "scenario-runs" / scenario, directory=True)
    records = safe_path(base / "scenario-records", directory=True)
    output = Path(output).absolute()
    require(output.suffix.lower() == ".zip", "public export destination must be a ZIP file")
    safe_path(output.parent, directory=True)
    require(not output.exists() and not output.is_symlink(), "export destination already exists")
    require(not output.is_relative_to(scene) and not output.is_relative_to(records), "export destination overlaps evidence inputs")
    prefix = "scenario-runs/" + scenario + "/"
    payloads = {}
    events = read_public(scene / "events.jsonl", MAX_EVENTS)
    session_id = validate_events(events)
    payloads[prefix + "events.jsonl"] = events
    for rid in ("r1", "r2", "r3"):
        path = scene / ("coordinator-checkpoint.json." + rid)
        if path.exists() or path.is_symlink():
            data = read_public(path, MAX_OTHER)
            validate_checkpoint(data, session_id)
            payloads[prefix + path.name] = data
    manifest = scene / "manifest.public.json"
    if not manifest.exists() and not manifest.is_symlink():
        manifest = scene / "manifest.json"
    payloads[prefix + "manifest.public.json"] = manifest_header(read_public(manifest, MAX_OTHER), session_id)
    hosts = records / (scenario + ".hosts.json")
    payloads["scenario-records/" + hosts.name] = hosts_header(read_public(hosts, MAX_OTHER))
    receipt = records / (scenario + ".receipt.json")
    run_receipt = scene / "run-receipt.json"
    receipt_data = read_public(receipt, MAX_OTHER) if receipt.exists() or receipt.is_symlink() else None
    run_data = read_public(run_receipt, MAX_OTHER) if run_receipt.exists() or run_receipt.is_symlink() else None
    if receipt_data is not None or run_data is not None:
        payloads["scenario-records/" + receipt.name] = receipt_header(receipt_data, run_data, scenario)
    for name in payloads:
        public_name(name, scenario)
    inventory = {"schema": SCHEMA, "scenario_id": scenario,
                 "exported_utc": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
                 "files": [{"path": name, "sha256": digest(data), "bytes": len(data)} for name, data in sorted(payloads.items())]}
    payloads["session-export.json"] = encoded(inventory)
    payloads["SHA256SUMS"] = "".join(digest(data) + "  " + name + "\n" for name, data in sorted(payloads.items())).encode("ascii")
    require(len(payloads) <= MAX_FILES and sum(map(len, payloads.values())) <= MAX_TOTAL, "public archive limit")
    require(len({name.casefold() for name in payloads}) == len(payloads), "public archive case collision")
    descriptor, temporary_name = tempfile.mkstemp(prefix=".public-session-", suffix=".zip.tmp", dir=output.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w+b") as stream:
            with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
                for name, data in sorted(payloads.items()):
                    info = zipfile.ZipInfo(name)
                    info.create_system = 3
                    info.external_attr = (stat.S_IFREG | 0o600) << 16
                    info.compress_type = zipfile.ZIP_DEFLATED
                    archive.writestr(info, data)
            stream.flush()
            os.fsync(stream.fileno())
        require(not output.exists() and not output.is_symlink(), "export destination appeared during build")
        # Atomic no-overwrite publication on the same filesystem. Never replace
        # an existing archive and never mutate the selected evidence files.
        publish_no_replace(temporary, output)
        result = {"schema": SCHEMA, "scenario_id": scenario, "output": str(output), "sha256": digest(output.read_bytes()),
                  "bytes": output.stat().st_size, "public_files": len(payloads), "ssh_executed": False}
        return result
    finally:
        if temporary.exists():
            temporary.unlink()
