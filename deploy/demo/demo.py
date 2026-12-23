#!/usr/bin/env python3
"""User-operated demo deployment. Importing this module performs no I/O."""
import argparse
import base64
import contextlib
import datetime as dt
import hashlib
import importlib.util
import ipaddress
import json
import ntpath
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import time
import urllib.parse
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from types import SimpleNamespace

import enrollment

try:
    import progress
except Exception:  # display is optional; a missing or broken module never stops the demo
    progress = None


class _NoProgress:
    """Fallback when progress.py cannot be imported: every hook is inert."""
    def __getattr__(self, name):
        return lambda *args, **kwargs: contextlib.nullcontext(SimpleNamespace(done=lambda code=0: None))


# Display-only hooks; replaced in main() according to --progress.
PROGRESS = progress.NULL if progress is not None else _NoProgress()


class DemoError(RuntimeError):
    pass


IDS = ["r1", "r2", "r3"]
AGENT_IDS = ("a1", "a2", "a3", "a4")
AGENT_WORKERS = 2
APPS = ["sender", "receiver", "agent", "coordinator", "receiver-keygen", "agent-keygen", "transferctl"]
FIELDS = {"id", "os", "ssh_host", "ssh_port", "ssh_user", "receiver_listen", "public_url", "workdir"}
VALUE_FLAGS = {"-secret", "-password", "-auth-secret", "-nats-password", "-nats-token"}


def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def sha256(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def regular(path):
    path = Path(path)
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise DemoError(f"expected absolute regular non-symlink file: {path}")
    if any(p.is_symlink() for p in path.parents):
        raise DemoError(f"symlink parent rejected: {path}")
    return path


def private_dir(path):
    path = Path(path)
    info = path.lstat()
    if path.is_symlink() or not stat.S_ISDIR(info.st_mode):
        raise DemoError("workdir must be a real directory")
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise DemoError("workdir must be owned by this account and have mode 0700")
    if any(p.is_symlink() for p in path.parents):
        raise DemoError("workdir has a symlink parent")
    return path


def write_file(path, data, exclusive=True):
    path = Path(path)
    if path.is_symlink():
        raise DemoError("symlink output rejected")
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW
    flags |= os.O_EXCL if exclusive else os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def write_json(path, data):
    write_file(path, (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode())


def read_json(path):
    return json.loads(regular(Path(path)).read_text(encoding="utf-8"))


@dataclass(frozen=True)
class Host:
    id: str
    os: str
    ssh_host: str
    ssh_port: int
    ssh_user: str
    receiver_listen: str
    public_url: str
    workdir: str


def dashboard_helper():
    # This is the helper shipped alongside the reviewed local tool, never a
    # replacement for, or modification to, an archived session's helper.
    path = regular(Path(__file__).resolve().with_name("remote_linux.py"))
    spec = importlib.util.spec_from_file_location("demo_dashboard_local_runtime", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class LocalDashboard:
    """Current local helper, confined to one verified scene and observation role."""
    def __init__(self, dc, workdir, binary_sha, metadata_flags=False, follow_v1=False):
        self.dc, self.work, self.binary_sha = dc, workdir, binary_sha
        self.metadata_flags = metadata_flags
        self.follow_v1 = follow_v1
        self.local = dashboard_helper()

    def remote(self, host, request):
        if (host != self.dc or not isinstance(request, dict)
                or request.get("op") not in {"start", "status", "stop"}
                or request.get("role") != "dashboard"):
            raise DemoError("dashboard adapter allows only the local owned observation role")
        if request["op"] == "start" and request.get("exe") != "transferctl":
            raise DemoError("dashboard adapter executable mismatch")
        check_hashes({"transferctl": sha256(regular(self.work / "transferctl"))},
                     {"transferctl": self.binary_sha})
        return self.local.execute({**request, "workdir": str(self.work)}, helper_parent=self.work)


def validate_hosts(document, require_all=True):
    if not isinstance(document, dict) or set(document) != {"hosts"} or not isinstance(document["hosts"], list):
        raise DemoError("hosts document must contain only a hosts array")
    if (require_all and len(document["hosts"]) != 3) or (not require_all and len(document["hosts"]) > 3):
        raise DemoError("exactly r1, r2, r3 are required")
    hosts = []
    for row in document["hosts"]:
        if not isinstance(row, dict) or set(row) != FIELDS:
            raise DemoError("unexpected or missing host fields")
        if any(not isinstance(row[f], str) or not row[f] for f in FIELDS - {"ssh_port"}):
            raise DemoError("host string fields must be nonempty")
        if row["id"] not in IDS or row["os"] not in ("linux", "windows"):
            raise DemoError("unsupported host identity or OS")
        if type(row["ssh_port"]) is not int or not 1 <= row["ssh_port"] <= 65535:
            raise DemoError("invalid SSH port")
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", row["ssh_user"]) or "FILL" in row["ssh_user"]:
            raise DemoError("fill in a simple SSH account name")
        try:
            address = ipaddress.IPv4Address(row["ssh_host"])
        except ValueError as exc:
            raise DemoError("SSH host must be an explicit IPv4 address") from exc
        if address.is_loopback or address.is_unspecified or address.is_multicast or address.is_link_local:
            raise DemoError("invalid demo host address")
        url = urllib.parse.urlsplit(row["public_url"])
        try:
            port = url.port
            bind, listen_port = row["receiver_listen"].rsplit(":", 1)
            listen_port = int(listen_port)
        except ValueError as exc:
            raise DemoError("invalid receiver port") from exc
        if url.scheme != "http" or url.username is not None or url.password is not None or url.query or url.fragment or url.path not in ("", "/"):
            raise DemoError("public_url must be a plain http origin without credentials")
        if port is None or not 1 <= port <= 65535 or port != listen_port:
            raise DemoError("listen and public URL ports must match")
        if row["id"] == "r1":
            if row["os"] != "linux" or bind != "127.0.0.1" or url.hostname != "127.0.0.1":
                raise DemoError("r1 must be Linux and bind/serve on 127.0.0.1")
        else:
            if url.hostname != row["ssh_host"] or bind not in ("0.0.0.0", row["ssh_host"]):
                raise DemoError("remote receiver URL/listen mismatch")
            if row["os"] != ("linux" if row["id"] == "r2" else "windows"):
                raise DemoError("r2 must be Linux and r3 must be Windows")
        work = row["workdir"]
        if any(c in work for c in "\r\n\x00\"'`$;&|<>*") or ".." in work.replace("\\", "/").split("/"):
            raise DemoError("unsafe workdir")
        if row["os"] == "linux":
            p = PurePosixPath(work)
            if not p.is_absolute() or len(p.parts) < 4 or "\\" in work or ":" in work:
                raise DemoError("use a dedicated absolute Linux workdir")
        else:
            p = PureWindowsPath(work)
            if not re.fullmatch(r"[A-Za-z]:", p.drive) or not p.is_absolute() or len(p.parts) < 4:
                raise DemoError("use a dedicated absolute drive-qualified Windows workdir")
        hosts.append(Host(**row))
    if (require_all and {h.id for h in hosts} != set(IDS)) or len({h.id for h in hosts}) != len(hosts) or len({h.ssh_host for h in hosts}) != len(hosts):
        raise DemoError("duplicate receiver ID or host address")
    return sorted(hosts, key=lambda h: IDS.index(h.id))


def load_hosts(path):
    return validate_hosts(read_json(path))


def fpath(host, name):
    return str((PureWindowsPath if host.os == "windows" else PurePosixPath)(host.workdir) / name)


def validate_argv(argv):
    if not isinstance(argv, list) or not argv or any(not isinstance(v, str) or "\x00" in v for v in argv):
        raise DemoError("invalid argument vector")
    if any(v.split("=", 1)[0] in VALUE_FLAGS or v == "dev-secret" for v in argv):
        raise DemoError("secret values are forbidden in argv; use files")
    return argv


def sender_argv(binary, workdir, ids, keyids, port=29000):
    p = PurePosixPath(workdir)
    return validate_argv([str(binary), "-file", str(p / "source.bin"), "-listen", f"127.0.0.1:{port}",
                          "-secret-file", str(p / "transfer-secret.txt"), "-receiver-id", ",".join(ids),
                          "-receiver-key-id", ",".join(keyids), "-receiver-public-keyring", str(p / "receivers.public.json"),
                          "-manifest-out", str(p / "manifest.json")])


def max_receiver_writes():
    if not AGENT_IDS or len(set(AGENT_IDS)) != len(AGENT_IDS) or type(AGENT_WORKERS) is not int or AGENT_WORKERS < 1:
        raise DemoError("invalid demo Agent concurrency")
    return len(AGENT_IDS) * AGENT_WORKERS


def receiver_argv(host):
    binary = fpath(host, "receiver.exe" if host.os == "windows" else "receiver")
    return validate_argv([binary, "-out", fpath(host, "output.bin"), "-listen", host.receiver_listen,
                          "-manifest", fpath(host, "manifest.json"), "-secret-file", fpath(host, "transfer-secret.txt"),
                          "-receiver-id", host.id, "-receiver-private-keyring", fpath(host, host.id + ".private.json"),
                          "-require-key-envelope", "-ledger", fpath(host, "output.bin.ledger.json"),
                          "-max-concurrent-writes", str(max_receiver_writes())])


def agent_argv(binary, workdir, agent_id, nats_url, malicious=False):
    if agent_id not in AGENT_IDS or (malicious and agent_id != AGENT_IDS[-1]):
        raise DemoError("only the last Agent may be malicious")
    argv = [str(binary), "-id", agent_id, "-nats", nats_url, "-jetstream", "-workers", str(AGENT_WORKERS),
            "-instance-lock-dir", str(PurePosixPath(workdir) / "agent-locks"),
            "-upload-dial-timeout", "3s", "-upload-response-header-timeout", "10s",
            "-upload-timeout", "20s"]
    if malicious:
        argv += ["-tamper-rate", "1", "-ground-truth", "persistently-malicious"]
    return validate_argv(argv)


def coordinator_argv(binary, workdir, hosts, nats_url, sender_port=29000):
    p = PurePosixPath(workdir)
    return validate_argv([str(binary), "-manifest", str(p / "manifest.json"), "-sender", f"http://127.0.0.1:{sender_port}",
                          "-receivers", ",".join(h.id + "=" + h.public_url.rstrip("/") for h in hosts),
                          "-nats", nats_url, "-jetstream", "-secret-file", str(p / "transfer-secret.txt"),
                          "-mode", "dual-trust-adaptive", "-checkpoint", str(p / "coordinator-checkpoint.json"),
                          "-event-log", str(p / "events.jsonl"), "-max-in-flight-per-lane", "3",
                          "-trust-snapshot-interval", "2s",
                          # Opt-in multi-receiver loop optimisations (off by default in the Coordinator).
                          "-checkpoint-min-interval", "1s", "-dispatch-saturation-break"])



def dashboard_duration_seconds(value):
    match = re.fullmatch(r"([1-9][0-9]*)(s|m|h)", value)
    if match is None or int(match[1]) * {"s": 1, "m": 60, "h": 3600}[match[2]] > 86400:
        raise DemoError("dashboard session duration must be positive whole s/m/h and at most 24h")
    return int(match[1]) * {"s": 1, "m": 60, "h": 3600}[match[2]]


def dashboard_argv(binary, workdir, target, replay=False, receipt=None, verify_mac=False, hosts=None,
                   follow=False, session_ttl=None, session_idle_timeout=None):
    """Credentials remain file arguments; --show-token is a separate TTY-only action."""
    base, target = PurePosixPath(workdir), PurePosixPath(target)
    argv = [str(binary), "session", "-listen", "127.0.0.1:8788",
            "-control-token-file", str(base / "session-control-token.txt")]
    if follow:
        if replay:
            raise DemoError("dashboard follow and replay modes are exclusive")
        argv += ["-follow-dir", str(base)]
    elif replay:
        argv += ["-replay", str(target)]
    else:
        argv += ["-events", str(target / "events.jsonl"), "-checkpoint-dir", str(target)]
    if receipt is not None and not follow:
        argv += ["-receipt-file", str(receipt)]
    if hosts is not None and not follow:
        argv += ["-hosts-file", str(hosts)]
    if verify_mac:
        argv += ["-secret-file", str(target / "transfer-secret.txt")]
    for flag, value in (("-session-ttl", session_ttl), ("-session-idle-timeout", session_idle_timeout)):
        if value is not None:
            dashboard_duration_seconds(value)
            argv += [flag, value]
    return validate_argv(argv)


def dashboard_port_available():
    # Only a local bind test; it sends no HTTP/SSH request and changes no service.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 8788))
    except OSError as exc:
        raise DemoError("dashboard loopback port 8788 is unavailable") from exc


def dashboard_ready(tool, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not tool.remote(tool.dc, {"op": "status", "role": "dashboard"}).get("alive"):
            raise DemoError("owned dashboard exited during startup; preserve its logs")
        try:
            with urllib.request.urlopen("http://127.0.0.1:8788/api/status", timeout=1):
                raise DemoError("dashboard unexpectedly allowed an unauthenticated API request")
        except urllib.error.HTTPError as error:
            if error.code == 401:
                return
            raise DemoError("dashboard API readiness returned an unexpected HTTP status") from error
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(0.1)
    raise DemoError("dashboard readiness timed out; preserve its logs")


def dashboard_target(workdir, replay=None, live=False):
    """Resolve one private session without accepting arbitrary or traversing paths."""
    base = private_dir(workdir)
    pattern = r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}"
    if replay is not None and re.fullmatch(pattern, replay) is None:
        raise DemoError("--replay must be an exact scenario ID, not a path")
    if replay is not None:
        target = private_dir(private_dir(base / "scenario-runs") / replay)
    elif (base / "events.jsonl").exists():
        target = base
    else:
        parent = private_dir(base / "scenario-runs")
        names = sorted((p.name for p in parent.iterdir() if re.fullmatch(pattern, p.name)), reverse=True)
        if not names:
            raise DemoError("no current session events; select an existing scenario")
        # Do not silently fall back to an older run if the latest directory is corrupt.
        target = private_dir(parent / names[0])
    if not live or (target / "events.jsonl").exists():
        regular(target / "events.jsonl")
    receipt = None
    if target != base:
        candidate = base / "scenario-records" / (target.name + ".receipt.json")
        if candidate.exists() or live:
            private_dir(candidate.parent)
            receipt = regular(candidate) if candidate.exists() else candidate
    return target, receipt


def dashboard_token(path):
    path = Path(path)
    if path.exists() or path.is_symlink():
        regular(path)
        info = path.stat()
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600 or not 32 <= info.st_size <= 256:
            raise DemoError("dashboard token must be an owned 0600 regular file of bounded size")
        return
    write_file(path, base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=") + b"\n")


def require_token_terminal(enabled):
    if enabled and not sys.stdout.isatty():
        raise DemoError("--show-token requires the current trusted terminal; redirected output is refused")


def show_dashboard_token(path, enabled):
    if not enabled:
        return
    require_token_terminal(True)
    path = regular(path)
    before = path.stat()
    if before.st_uid != os.getuid() or stat.S_IMODE(before.st_mode) != 0o600 or not 32 <= before.st_size <= 256:
        raise DemoError("dashboard credential file must be owned and mode 0600")
    with path.open("rb") as stream:
        if not os.path.samestat(before, os.fstat(stream.fileno())):
            raise DemoError("dashboard credential file identity changed")
        value = stream.read(257).strip()
    if re.fullmatch(rb"[A-Za-z0-9_-]{43}", value) is None:
        raise DemoError("dashboard credential encoding is invalid")
    print("========== PRIVATE DASHBOARD LOGIN ==========\nWARNING: current trusted terminal only; do not record, share or paste this credential into logs.")
    sys.stdout.write(value.decode("ascii") + "\n")
    print("========== END PRIVATE DASHBOARD LOGIN ==========")


def dashboard_follow_pointer(workdir, scenario):
    if re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}", scenario) is None:
        raise DemoError("invalid dashboard follow scenario ID")
    base = private_dir(workdir)
    private_dir(private_dir(base / "scenario-runs") / scenario)
    pointer = base / "session-view-current.json"
    if pointer.exists() or pointer.is_symlink():
        prior = read_json(pointer)
        if (not isinstance(prior, dict) or set(prior) != {"schema", "scenario_id"}
                or prior["schema"] != "capstone-session-follow-v1"
                or re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}", str(prior["scenario_id"])) is None):
            raise DemoError("invalid existing dashboard follow pointer")
    enrollment.atomic_bytes(pointer, (json.dumps({"schema": "capstone-session-follow-v1", "scenario_id": scenario}, sort_keys=True) + "\n").encode())


@contextlib.contextmanager
def dashboard_operation(workdir):
    """Serialize panel lifecycle with standalone dashboard commands on the DC."""
    import fcntl
    descriptor = os.open(Path(workdir) / ".dashboard.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "r+") as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise DemoError("dashboard lock must be an owned 0600 regular file")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise DemoError("another dashboard command owns the DC workdir lock") from error
        yield


def validate_public_ring(rings, receiver_ids):
    keys, key_ids = [], set()
    now = dt.datetime.now(dt.timezone.utc)
    for ring in rings:
        if not isinstance(ring, dict) or set(ring) != {"version", "generation", "keys"} or ring["version"] != 1 or ring["generation"] != 1 or not isinstance(ring["keys"], list):
            raise DemoError("invalid public keyring schema")
        for key in ring["keys"]:
            fields = {"key_id", "receiver_id", "public_key", "activated_at", "expires_at", "status"}
            if not isinstance(key, dict) or not (set(key) == fields or
                    (set(key) == fields | {"revoked_at"} and key["revoked_at"] == "0001-01-01T00:00:00Z")):
                raise DemoError("private or unexpected fields in public keyring")
            if key["receiver_id"] not in receiver_ids or key["key_id"] != key["receiver_id"] + "-key" or key["key_id"] in key_ids or key["status"] != "active":
                raise DemoError("key identity/status mismatch")
            try:
                public = key["public_key"]
                raw = base64.b64decode(public + "=" * (-len(public) % 4), validate=True)
                activated = dt.datetime.fromisoformat(key["activated_at"].replace("Z", "+00:00"))
                expires = dt.datetime.fromisoformat(key["expires_at"].replace("Z", "+00:00"))
                if len(raw) != 32 or "=" in public or base64.b64encode(raw).decode().rstrip("=") != public or not activated <= now < expires:
                    raise ValueError("invalid key bytes or dates")
            except (ValueError, TypeError, AttributeError) as exc:
                raise DemoError("invalid public key or validity window") from exc
            keys.append(key)
            key_ids.add(key["key_id"])
    if len(keys) != len(receiver_ids) or {k["receiver_id"] for k in keys} != set(receiver_ids):
        raise DemoError("exactly one public key per Receiver required")
    keys.sort(key=lambda k: receiver_ids.index(k["receiver_id"]))
    return {"version": 1, "generation": 1, "keys": keys}


def check_hashes(actual, expected):
    if set(actual) != set(expected) or any(not re.fullmatch(r"[0-9a-f]{64}", str(v)) for v in actual.values()):
        raise DemoError("SHA list has missing, extra, duplicate or invalid entries")
    if any(actual[k] != expected[k] for k in expected):
        raise DemoError("SHA-256 mismatch")


def files_by_name(rows, expected_names):
    if not isinstance(rows, list) or any(not isinstance(row, dict) or not isinstance(row.get("name"), str) for row in rows):
        raise DemoError("invalid helper file response")
    result = {row["name"]: row for row in rows}
    if len(result) != len(rows) or set(result) != set(expected_names):
        raise DemoError("duplicate, missing or extra helper file response")
    return result


def _lane_events(text, session_id, lane_ids):
    start, ends = None, {}
    for line in text.splitlines():
        event = json.loads(line)
        if not isinstance(event, dict):
            raise DemoError("lane event must be a JSON object")
        kind = event.get("type")
        if kind not in ("multi_receiver_session", "receiver_lane_final", "receiver_lane_failed"):
            continue
        if event.get("session_id") != session_id:
            raise DemoError("event session identity mismatch")
        if not isinstance(event.get("timestamp"), str):
            raise DemoError("lane event timestamp must be a string")
        stamp = dt.datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            raise DemoError("event timestamp must include its UTC offset")
        if kind == "multi_receiver_session":
            if start is not None:
                raise DemoError("duplicate session start event")
            start = stamp
        else:
            metrics = event.get("metrics", {})
            if not isinstance(metrics, dict):
                raise DemoError("terminal lane metrics must be a JSON object")
            rid = metrics.get("receiver_id")
            if rid not in lane_ids or rid in ends:
                raise DemoError("duplicate or unknown terminal lane event")
            ends[rid] = stamp
    if start is None or any(end < start for end in ends.values()):
        raise DemoError("missing session start or negative lane duration")
    return start, ends


def parse_lane_timings(text, session_id, lane_ids):
    start, ends = _lane_events(text, session_id, lane_ids)
    return {rid: (ends[rid] - start).total_seconds() if rid in ends else None for rid in lane_ids}


def parse_lane_terminal_times(text, session_id, lane_ids):
    _, ends = _lane_events(text, session_id, lane_ids)
    return {rid: ends[rid].astimezone(dt.timezone.utc).isoformat() if rid in ends else None for rid in lane_ids}


def finalize_fault_record(fault, lane_ends):
    result = dict(fault)
    result["fault_effective"] = False
    if not fault.get("requested"):
        result["effectiveness_reason"] = "not_requested"
    elif not fault.get("stop_completed_utc"):
        result["effectiveness_reason"] = "stop_not_completed"
    elif fault.get("stop_state") != "stopped":
        result["effectiveness_reason"] = "receiver_was_not_running"
    else:
        issued = dt.datetime.fromisoformat(fault["stop_issued_utc"].replace("Z", "+00:00"))
        completed = dt.datetime.fromisoformat(fault["stop_completed_utc"].replace("Z", "+00:00"))
        if issued.tzinfo is None or completed.tzinfo is None or completed < issued:
            raise DemoError("invalid fault stop timestamp order or UTC offset")
        ended = lane_ends.get(fault["target_receiver"])
        if ended is None:
            result["fault_effective"] = None
            result["effectiveness_reason"] = "missing_terminal_event"
        else:
            terminal = dt.datetime.fromisoformat(ended.replace("Z", "+00:00"))
            if terminal.tzinfo is None:
                raise DemoError("lane terminal timestamp must include its UTC offset")
            result["fault_effective"] = terminal > completed
            result["effectiveness_reason"] = ("receiver_stopped_before_lane_ended" if terminal > completed
                                               else "lane_ended_before_stop_completed")
    return result


def parse_lane_summaries(text, lane_ids):
    result = {}
    for line in text.splitlines():
        if "LANE_SUMMARY " not in line:
            continue
        fields = dict(re.findall(r"(\w+)=([^\s]+)", line.split("LANE_SUMMARY ", 1)[1]))
        rid = fields.get("receiver")
        if rid not in lane_ids or rid in result or fields.get("status") not in ("verified", "failed"):
            raise DemoError("invalid or duplicate lane summary")
        result[rid] = fields
    return result


def cache_metrics(logs, lane_ids):
    agents, lanes = {}, {rid: {} for rid in lane_ids}
    pattern = re.compile(r"agent=(\S+) receiver_id=(\S+) chunk_cache hits=(\d+) misses=(\d+) cached_bytes=(\d+)")
    for aid, text in logs.items():
        for found in pattern.finditer(text):
            if found[1] != aid or found[2] not in lanes:
                raise DemoError("unexpected cache log identity")
            row = {"hits": int(found[3]), "misses": int(found[4]), "cached_bytes": int(found[5])}
            # Concurrent workers can print older snapshots after newer ones.
            prior = agents.get(aid)
            if prior is None or row["hits"] + row["misses"] >= prior["hits"] + prior["misses"]:
                agents[aid] = row
            lane_prior = lanes[found[2]].get(aid)
            if lane_prior is None or row["hits"] + row["misses"] >= lane_prior["hits"] + lane_prior["misses"]:
                lanes[found[2]][aid] = row.copy()
    complete = set(agents) == set(logs) and bool(logs)
    return {"scope": "shared cumulative Agent cache; lane values are observed cumulative snapshots",
            "agents": agents, "lanes": lanes,
            "total_hits": sum(v["hits"] for v in agents.values()) if complete else None,
            "total_misses": sum(v["misses"] for v in agents.values()) if complete else None,
            "complete_agent_coverage": complete}


def strip_clixml(text):
    """Remove explicit progress records, retaining all other serialized diagnostics."""
    text = re.sub(r"(?m)^\s*#< CLIXML[^\r\n]*\r?\n?", "", text)

    def extract(match):
        try:
            root = ET.fromstring(match.group())
        except ET.ParseError:
            # A damaged envelope is evidence, not proof that stderr was only progress.
            return "[invalid CLIXML envelope] " + re.sub(r"<[^>]*(?:>|$)", "", match.group())
        messages = []
        for node in root:
            if node.attrib.get("S", "").casefold() == "progress":
                continue
            rendered = next((child for child in node.iter()
                             if child.tag.rsplit("}", 1)[-1] == "ToString"), None)
            value = "".join((rendered if rendered is not None else node).itertext())
            value = re.sub(r"_x([0-9a-fA-F]{4})_", lambda m: chr(int(m[1], 16)), value)
            value = value.encode("utf-16-le", errors="surrogatepass").decode("utf-16-le", errors="replace")
            if value.strip():
                messages.append(value)
        return "\n".join(messages)

    return re.sub(r"<Objs(?:\s[^>]*)?>.*?(?:</Objs>|$)", extract, text, flags=re.S).strip()


def decode_response(host_id, op, returncode, stdout, stderr):
    """Decode only response data; never include the command or request in errors."""
    try:
        response = json.loads(stdout)
    except (ValueError, TypeError):
        response = None
    if isinstance(response, dict) and response.get("ok") is False:
        error = response.get("error")
        reason = response.get("reason")
        error = error if isinstance(error, str) else "remote error"
        reason = reason if isinstance(reason, str) else "no textual reason supplied"
        raise DemoError(f"{host_id} {op} failed: {error}: {reason}")
    if returncode:
        detail = strip_clixml(stderr)[-2000:]
        output = stdout.strip()[-2000:]
        raise DemoError(f"{host_id} {op} failed: exit={returncode}; stderr={detail}; stdout={output}")
    if not isinstance(response, dict):
        raise DemoError(f"{host_id} {op} returned invalid JSON object; stderr={strip_clixml(stderr)[-2000:]}; stdout={stdout.strip()[-2000:]}")
    return response


class SSHTransport:
    def __init__(self, known_hosts, identity_public, runner=None):
        self.known_hosts = regular(Path(known_hosts))
        self.identity_public = regular(Path(identity_public))
        if self.identity_public.suffix != ".pub":
            raise DemoError("select the agent identity using only its .pub file")
        public = self.identity_public.read_text(encoding="ascii").strip()
        if not re.fullmatch(r"(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp\d+) [A-Za-z0-9+/=]+(?: [^\r\n]*)?", public):
            raise DemoError("invalid SSH public identity file")
        if not self.known_hosts.stat().st_size or (os.name == "posix" and self.known_hosts.stat().st_mode & 0o022):
            raise DemoError("pinned known_hosts must be nonempty and not group/world writable")
        self.known_sha = sha256(self.known_hosts)
        self.public_sha = sha256(self.identity_public)
        self.runner = runner or subprocess.run

    def options(self):
        return ["-F", "/dev/null", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                "-o", "UserKnownHostsFile=" + str(self.known_hosts), "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", "IdentitiesOnly=yes", "-o", "IdentityFile=" + str(self.identity_public),
                "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
                "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", "-o", "UpdateHostKeys=no",
                "-o", "VerifyHostKeyDNS=no", "-o", "ProxyCommand=none", "-o", "ProxyJump=none",
                "-o", "PermitLocalCommand=no", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ConnectTimeout=10"]

    def ssh_argv(self, host, command):
        return ["ssh", *self.options(), "-T", "-p", str(host.ssh_port), host.ssh_user + "@" + host.ssh_host, command]

    def scp_argv(self, host, localfiles, remote_dir, download=False):
        target = host.ssh_user + "@" + host.ssh_host + ":" + remote_dir.replace("\\", "/")
        if download:
            if len(localfiles) != 1:
                raise DemoError("downloads must name one allowlisted file")
            return ["scp", *self.options(), "-P", str(host.ssh_port), target, str(localfiles[0])]
        return ["scp", *self.options(), "-P", str(host.ssh_port), *(str(p) for p in localfiles), target + "/"]

    def execute_result(self, argv, payload=None, timeout=120):
        if sha256(self.known_hosts) != self.known_sha or sha256(self.identity_public) != self.public_sha:
            raise DemoError("pinned SSH files changed during command")
        sock = os.environ.get("SSH_AUTH_SOCK")
        if not sock or not stat.S_ISSOCK(os.stat(sock).st_mode):
            raise DemoError("load your dedicated passphrase key into ssh-agent first")
        result = self.runner(argv, input=payload, text=True, capture_output=True, timeout=timeout, check=False)
        return result.returncode, result.stdout, result.stderr

    def execute(self, argv, payload=None, timeout=120):
        returncode, stdout, stderr = self.execute_result(argv, payload, timeout)
        if returncode:
            raise DemoError(f"SSH/SCP failed: exit={returncode}; stderr={strip_clixml(stderr)[-2000:]}; stdout={stdout.strip()[-2000:]}")
        return stdout


def powershell_command(script):
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    return "powershell.exe -NoProfile -NonInteractive -EncodedCommand " + encoded


def psquote(value):
    return "'" + value.replace("'", "''") + "'"


READONLY_LINUX = '''import json,os,signal,stat,sys
assert sys.platform.startswith('linux'), 'Linux required'
assert sys.version_info >= (3,9), 'remote Python 3.9 or above required'
assert hasattr(os,'pidfd_open') and hasattr(signal,'pidfd_send_signal'), 'safe pidfd stop support required'
fd=os.pidfd_open(os.getpid()); os.close(fd)
r=json.load(sys.stdin); p=r['workdir']; s=os.lstat(p)
assert stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode), 'real workdir required'
assert s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700, 'workdir needs owner and 0700'
assert os.path.realpath(p)==p and os.access(p,os.W_OK|os.X_OK), 'unsafe/unwritable workdir'
for name in r.get('names',[]):
 q=os.path.join(p,name)
 assert not os.path.lexists(q) or (not os.path.islink(q) and stat.S_ISREG(os.lstat(q).st_mode)), 'unsafe target'
 assert not r.get('absent') or not os.path.lexists(q), 'target already exists'
port=r.get('port'); busy=False
if port is not None:
 for net in ('/proc/net/tcp','/proc/net/tcp6'):
  for line in open(net).readlines()[1:]:
   c=line.split()
   if c[3]=='0A' and int(c[1].rsplit(':',1)[1],16)==port: busy=True
assert not busy, 'receiver port occupied'
distro=None
try:
 for line in open('/etc/os-release'):
  if line.startswith('ID='): distro=line[3:].strip().strip('"')[:32]
except OSError: pass
print(json.dumps({'ok':True,'os':'linux','workdir':p,'port':port,'distro':distro}))
'''


READONLY_WINDOWS = r'''$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$r=[Console]::In.ReadToEnd()|ConvertFrom-Json
$i=Get-Item -LiteralPath $r.workdir -Force
if(-not $i.PSIsContainer -or ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'real workdir required'}
$canonical=[IO.Path]::GetFullPath($r.workdir)
if($canonical.TrimEnd('\') -ne $r.workdir.TrimEnd('\')){throw 'canonical workdir required'}
$ancestor=$canonical
while($ancestor){$item=Get-Item -LiteralPath $ancestor -Force;if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'reparse ancestor rejected'};$ancestor=[IO.Path]::GetDirectoryName($ancestor)}
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$a=Get-Acl -LiteralPath $r.workdir
if(-not $a.AreAccessRulesProtected){throw 'disable inherited ACL on dedicated workdir'}
$owner=$a.GetOwner([Security.Principal.SecurityIdentifier]).Value
if($owner -ne $sid){throw 'workdir must belong to deployment account'}
$own=$false
foreach($entry in $a.Access){$s=$entry.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
 if($s -notin @($sid,'S-1-5-18') -or $entry.AccessControlType -ne 'Allow'){throw 'workdir ACL must allow only current account and SYSTEM'}
 if($s -eq $sid -and ($entry.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl){$own=$true}}
if(-not $own){throw 'workdir not writable by current account'}
foreach($name in $r.names){$p=Join-Path $r.workdir $name;if(Test-Path -LiteralPath $p){if($r.absent){throw 'target already exists'};$f=Get-Item -LiteralPath $p -Force;if($f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'unsafe target'}}}
if([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT){throw 'Windows required'}
$cv=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop;$product=$cv.ProductName;$build=$cv.CurrentBuild
if($product -notmatch 'Windows'){throw 'Windows required'}
$listeners=[Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
if($null -ne $r.port -and @($listeners|Where-Object Port -eq $r.port).Count){throw 'receiver port occupied'}
@{ok=$true;os='windows';product_name=$product;build=$build;workdir=$r.workdir;port=$r.port}|ConvertTo-Json -Compress
'''


class Demo:
    def __init__(self, args):
        self.args = args
        self.hosts = load_hosts(Path(args.hosts))
        self.dc = self.hosts[0]
        self.work = private_dir(self.dc.workdir)
        self.dist = Path(args.dist).absolute()
        self.transport = SSHTransport(Path(args.known_hosts), Path(args.identity_public))
        self.local = None
        self.config = {"hosts_sha256": sha256(Path(args.hosts)), "known_hosts_sha256": self.transport.known_sha,
                       "identity_public_sha256": self.transport.public_sha}
        previous = self.work / "push-receipt.json"
        if args.command not in {"check", "dashboard"} and previous.exists() and read_json(previous)["config"] != self.config:
            raise DemoError("hosts or pinned SSH identity changed; use a fresh dedicated workdir")

    def ensure_dc(self):
        result = subprocess.run(["ip", "-j", "-4", "address", "show"], capture_output=True, text=True, check=True)
        addresses = {a["local"] for i in json.loads(result.stdout) for a in i.get("addr_info", []) if a.get("family") == "inet"}
        if self.dc.ssh_host not in addresses:
            raise DemoError("execute on the DC identified by r1.ssh_host; SG is excluded")

    def remote(self, host, request):
        request = {**request, "workdir": host.workdir}
        helper_name = "remote_linux.py" if host.os == "linux" else "remote_windows.ps1"
        pinned = read_json(self.work / "push-receipt.json")["hosts"][host.id][helper_name]
        self.read_only(host)
        self.bootstrap_hashes(host, {helper_name: pinned})
        if host.id == "r1":
            if self.local is None:
                path = self.work / "remote_linux.py"
                expected = read_json(self.work / "push-receipt.json")["hosts"]["r1"]["remote_linux.py"]
                check_hashes({path.name: sha256(regular(path))}, {path.name: expected})
                spec = importlib.util.spec_from_file_location("demo_local_runtime", path)
                module = importlib.util.module_from_spec(spec)
                sys.modules[spec.name] = module
                spec.loader.exec_module(module)
                self.local = module
            response = self.local.dispatch(request)
        else:
            if host.os == "linux":
                command = "python3 -E " + shlex.quote(fpath(host, "remote_linux.py"))
            else:
                command = powershell_command("& " + psquote(fpath(host, "remote_windows.ps1")))
            response = decode_response(host.id, request["op"], *self.transport.execute_result(
                self.transport.ssh_argv(host, command), json.dumps(request)))
        if not response.get("ok"):
            raise DemoError(f"{host.id} {request['op']} failed: {response.get('error', 'remote error')}: {response.get('reason', 'no textual reason supplied')}")
        return response

    def read_only(self, host, names=None, absent=False, port=None):
        request = {"workdir": host.workdir, "port": port, "names": names or [], "absent": absent}
        if host.id == "r1":
            result = subprocess.run([sys.executable, "-E", "-c", READONLY_LINUX], input=json.dumps(request),
                                    text=True, capture_output=True, check=False)
            response = decode_response(host.id, "read_only", result.returncode, result.stdout, result.stderr)
        else:
            script = "python3 -E -c " + shlex.quote(READONLY_LINUX) if host.os == "linux" else powershell_command(READONLY_WINDOWS)
            response = decode_response(host.id, "read_only", *self.transport.execute_result(
                self.transport.ssh_argv(host, script), json.dumps(request)))
        if response.get("os") != host.os or response.get("ok") is not True:
            raise DemoError("OS/read-only check mismatch")
        PROGRESS.host_os(host.id, host.os, response.get("distro"), response.get("build"))
        return response

    def check(self, names=None):
        results = {h.id: self.read_only(h, (names or {}).get(h.id, []), absent=names is not None,
                                     port=urllib.parse.urlsplit(h.public_url).port) for h in self.hosts}
        print(json.dumps({"read_only": True, "hosts": results}, indent=2))
        return results

    def dist_hashes(self):
        expected = {}
        for line in regular(self.dist / "SHA256SUMS").read_text(encoding="ascii").splitlines():
            found = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
            if not found or found[2] in expected:
                raise DemoError("invalid or duplicate dist manifest entry")
            expected[found[2]] = found[1]
        required = {osname + "/" + app + (".exe" if osname == "windows" else "") for osname in ("linux", "windows") for app in APPS} | {"build-info.txt"}
        if set(expected) != required:
            raise DemoError("dist manifest member set mismatch")
        actual = {name: sha256(regular(self.dist / name)) for name in required}
        check_hashes(actual, expected)
        return expected

    def copy_to(self, host, paths):
        if host.id == "r1":
            for source in paths:
                dest = self.work / source.name
                write_file(dest, regular(source).read_bytes())
                if source.name in APPS:
                    os.chmod(dest, 0o700)
                PROGRESS.file_done(host.id, source)
        else:
            self.read_only(host, [p.name for p in paths], absent=True)
            self.transport.execute(self.transport.scp_argv(host, paths, host.workdir))

    def verify_files(self, host, expected):
        result = self.remote(host, {"op": "verify", "files": [{"name": n, "sha256": v} for n, v in expected.items()]})
        rows = files_by_name(result["files"], expected)
        check_hashes({name: row.get("sha256") for name, row in rows.items()}, expected)

    def bootstrap_hashes(self, host, expected):
        # Never execute an uploaded helper until trusted inline code verifies its bytes.
        if host.os == "linux":
            script = "import json,subprocess,sys; r=json.load(sys.stdin); a={n:subprocess.check_output(['sha256sum','--',r['workdir']+'/'+n],text=True).split()[0].lower() for n in r['names']}; print(json.dumps(a))"
            command = "python3 -E -c " + shlex.quote(script)
        else:
            script = "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$r=[Console]::In.ReadToEnd()|ConvertFrom-Json;$a=@{};foreach($n in $r.names){$p=Join-Path $r.workdir $n;$a[$n]=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()};$a|ConvertTo-Json -Compress"
            command = powershell_command(script)
        request = json.dumps({"workdir": host.workdir, "names": list(expected)})
        if host.id == "r1":
            actual = {name: sha256(regular(self.work / name)) for name in expected}
        else:
            actual = decode_response(host.id, "bootstrap_hashes", *self.transport.execute_result(
                self.transport.ssh_argv(host, command), request))
        check_hashes(actual, expected)

    def push(self):
        if (self.work / "push-receipt.json").exists():
            raise DemoError("push already recorded; use a fresh workdir, never replace running binaries")
        hashes = self.dist_hashes()
        source = Path(__file__).resolve().parent
        entries = {}
        for host in self.hosts:
            names = [app + (".exe" if host.os == "windows" else "") for app in APPS]
            helper = "remote_linux.py" if host.os == "linux" else "remote_windows.ps1"
            entries[host.id] = {name: hashes[host.os + "/" + name] for name in names}
            entries[host.id][helper] = sha256(regular(source / helper))
            entries[host.id]["build-info.txt"] = hashes["build-info.txt"]
        self.check({rid: list(row) + ["SHA256SUMS"] for rid, row in entries.items()})
        # Stage only public binaries/helper metadata under the tool's own directory.
        stage = self.work / "push-stage"
        stage.mkdir(mode=0o700)
        for host in self.hosts:
            host_stage = stage / host.id
            host_stage.mkdir(mode=0o700)
            manifest = host_stage / "SHA256SUMS"
            write_file(manifest, "".join(f"{value}  {name}\n" for name, value in sorted(entries[host.id].items())).encode())
            helper = "remote_linux.py" if host.os == "linux" else "remote_windows.ps1"
            paths = [self.dist / host.os / (app + (".exe" if host.os == "windows" else "")) for app in APPS]
            paths += [source / helper, self.dist / "build-info.txt", manifest]
            with PROGRESS.files(host.id, paths):
                self.copy_to(host, paths)
            self.bootstrap_hashes(host, entries[host.id])
            PROGRESS.host(host.id, "run", "uploaded; bootstrap SHA-256 ok")
        # Receipt precedes local helper import, but is never a substitute for remote hash verification.
        write_json(self.work / "push-receipt.json", {"utc": utc(), "config": self.config, "hosts": entries, "verified": False})
        for host in self.hosts:
            self.verify_files(host, entries[host.id])
            PROGRESS.host(host.id, "ok", "uploaded; all SHA-256 verified")
        receipt = read_json(self.work / "push-receipt.json")
        receipt["verified"] = True
        write_file(self.work / "push-receipt.json", (json.dumps(receipt, indent=2) + "\n").encode(), exclusive=False)
        print("push: all binary/helper SHA-256 values verified")

    def require_push(self):
        receipt = read_json(self.work / "push-receipt.json")
        if receipt.get("verified") is not True:
            raise DemoError("push did not complete SHA verification")
        for host in self.hosts:
            PROGRESS.host(host.id, "run", "re-verifying pushed SHA-256")
            self.read_only(host)
            self.bootstrap_hashes(host, receipt["hosts"][host.id])
            self.verify_files(host, receipt["hosts"][host.id])
            PROGRESS.host(host.id, "ok", "pushed SHA-256 re-verified")

    def fetch(self, host, name, destination):
        allowed = {host.id + ".public.json", "receiver.stdout.log", "receiver.stderr.log", "output.bin.ledger.json"}
        if name not in allowed or Path(destination).exists():
            raise DemoError("download allowlist/exclusive destination violation")
        if host.id == "r1":
            write_file(destination, regular(self.work / name).read_bytes())
        else:
            self.transport.execute(self.transport.scp_argv(host, [Path(destination)], fpath(host, name), download=True))
            regular(destination)
            os.chmod(destination, 0o600)

    def keygen(self):
        self.require_push()
        public_dir = self.work / "public-receivers"
        public_dir.mkdir(mode=0o700)
        rings = []
        for host in self.hosts:
            PROGRESS.host(host.id, "run", "generating Receiver key on host")
            result = self.remote(host, {"op": "keygen", "receiver_id": host.id, "key_id": host.id + "-key"})
            name = host.id + ".public.json"
            if result.get("public_name") != name:
                raise DemoError("unexpected public key output filename")
            dest = public_dir / name
            self.fetch(host, name, dest)
            ring = read_json(dest)
            # Reject private material before merging or displaying any response.
            validate_public_ring([ring], [host.id])
            rings.append(ring)
            PROGRESS.host(host.id, "ok", "public key retrieved and validated")
        write_json(self.work / "receivers.public.json", validate_public_ring(rings, IDS))
        print("keygen: retrieved public JSON only; Receiver private keyrings remain on their hosts")

    def health(self, host):
        request = urllib.request.Request(host.public_url.rstrip("/") + "/health")
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=3) as response:
            return response.status == 200 and response.read(32).strip() == b"ok"

    def prepare(self):
        self.require_push()
        ring = validate_public_ring([read_json(self.work / "receivers.public.json")], IDS)
        if (self.work / "manifest.json").exists() or (self.work / "sender.pid.json").exists():
            raise DemoError("prepare is single-use; keep its Sender running until stop")
        write_file(self.work / "transfer-secret.txt", b"dev-secret\n")
        print("transfer-secret.txt: public demo value")
        target = self.work / "source.bin"
        PROGRESS.host(self.dc.id, "run", "writing source file")
        if self.args.source:
            source = regular(Path(self.args.source).absolute())
            if source != target:
                with source.open("rb") as src:
                    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
                    with os.fdopen(fd, "wb") as dst:
                        shutil.copyfileobj(src, dst, 1 << 20)
                        dst.flush()
                        os.fsync(dst.fileno())
        else:
            fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as dst:
                for _ in range(64):
                    dst.write(bytes(1 << 20))
                dst.flush()
                os.fsync(dst.fileno())
        source_sha = sha256(regular(target))
        if target.stat().st_size <= 0:
            raise DemoError("source file must be nonempty")
        self.read_only(self.dc, port=self.args.sender_port)
        PROGRESS.host(self.dc.id, "run", "starting Sender; waiting for manifest")
        self.remote(self.dc, {"op": "start", "role": "sender", "exe": "sender",
                              "argv": sender_argv(self.work / "sender", str(self.work), IDS, [k["key_id"] for k in ring["keys"]], self.args.sender_port)[1:]})
        deadline = time.monotonic() + 120
        while not (self.work / "manifest.json").exists():
            if not self.remote(self.dc, {"op": "status", "role": "sender"})["alive"]:
                raise DemoError("Sender exited before manifest creation; inspect sender logs")
            if time.monotonic() >= deadline:
                raise DemoError("manifest creation timed out")
            time.sleep(0.1)
        manifest = read_json(self.work / "manifest.json")
        if manifest.get("recipients") != IDS or not re.fullmatch(r"[0-9a-f]{64}", str(manifest.get("final_file_hash"))) or manifest.get("total_file_size") != target.stat().st_size or sha256(target) != source_sha:
            raise DemoError("manifest/source/recipient identity mismatch")
        PROGRESS.host(self.dc.id, "run", "manifest ready; waiting for Sender /health")
        deadline = time.monotonic() + 30
        while True:
            if not self.remote(self.dc, {"op": "status", "role": "sender"})["alive"]:
                raise DemoError("Sender exited after manifest creation")
            try:
                url = f"http://127.0.0.1:{self.args.sender_port}/health"
                with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url, timeout=3) as response:
                    if response.status == 200 and response.read(32).strip() == b"ok":
                        break
            except OSError:
                pass
            if time.monotonic() >= deadline:
                raise DemoError("owned Sender /health startup timed out")
            time.sleep(0.1)
        PROGRESS.host(self.dc.id, "ok", "Sender healthy; manifest created")
        for host in self.hosts[1:]:
            PROGRESS.host(host.id, "run", "copying manifest")
            self.copy_to(host, [self.work / "manifest.json", self.work / "transfer-secret.txt"])
            self.verify_files(host, {name: sha256(self.work / name) for name in ("manifest.json", "transfer-secret.txt")})
            PROGRESS.host(host.id, "ok", "manifest SHA-256 verified")
        write_json(self.work / "prepare-receipt.json", {"utc": utc(), "source_sha256": source_sha, "source_bytes": target.stat().st_size,
                   "fixture": "selected user file" if self.args.source else "public 64 MiB zero-byte fixture v1",
                   "manifest_sha256": sha256(self.work / "manifest.json"), "session_id": manifest["session_id"],
                   "sender_port": self.args.sender_port, "hmac": "public demo value"})

    def prepared(self):
        receipt = read_json(self.work / "prepare-receipt.json")
        check_hashes({"source.bin": sha256(regular(self.work / "source.bin")), "manifest.json": sha256(regular(self.work / "manifest.json"))},
                     {"source.bin": receipt["source_sha256"], "manifest.json": receipt["manifest_sha256"]})
        return receipt

    def start_receivers(self):
        self.require_push()
        self.prepared()
        for host in self.hosts:
            PROGRESS.host(host.id, "run", "starting Receiver")
            self.read_only(host, port=urllib.parse.urlsplit(host.public_url).port)
            self.verify_files(host, {name: sha256(self.work / name) for name in ("manifest.json", "transfer-secret.txt")})
            self.remote(host, {"op": "start", "role": "receiver", "exe": "receiver.exe" if host.os == "windows" else "receiver", "argv": receiver_argv(host)[1:]})
            PROGRESS.host(host.id, "run", "started; waiting for /health")
        for host in self.hosts:
            deadline = time.monotonic() + 60
            last = "no response"
            while time.monotonic() < deadline:
                try:
                    if self.health(host):
                        break
                    last = "health response was not ok"
                except (OSError, ValueError) as exc:
                    last = str(exc)
                if not self.remote(host, {"op": "status", "role": "receiver"})["alive"]:
                    raise DemoError(f"{host.id} Receiver exited; inspect its logs")
                time.sleep(0.2)
            else:
                raise DemoError(f"{host.id} /health timed out: {last}")
            PROGRESS.host(host.id, "ok", "Receiver /health ok")
        print("start-receivers: all /health endpoints returned ok")

    def run(self):
        self.require_push()
        receipt = self.prepared()
        manifest = read_json(self.work / "manifest.json")
        if self.args.kill_receiver and not 1 <= self.args.after_chunks < manifest["total_chunks"]:
            raise DemoError("after-chunks must be positive and smaller than total_chunks")
        for host in self.hosts:
            if not self.health(host) or not self.remote(host, {"op": "status", "role": "receiver"})["alive"]:
                raise DemoError("every owned Receiver must be healthy before run")
        if not self.remote(self.dc, {"op": "status", "role": "sender"})["alive"]:
            raise DemoError("the prepare Sender must still be running")
        nats = regular(Path(self.args.nats_server).absolute())
        if nats != self.work / "nats-server":
            raise DemoError("place nats-server inside the dedicated DC workdir")
        if self.args.nats_port in [urllib.parse.urlsplit(h.public_url).port for h in self.hosts if h.id == "r1"] + [receipt["sender_port"]]:
            raise DemoError("DC ports must be distinct")
        if (self.work / "nats-store").exists():
            raise DemoError("use a fresh independent NATS store")
        # A read-only socket table inspection avoids attaching to an unrelated NATS server.
        for net in ("/proc/net/tcp", "/proc/net/tcp6"):
            for line in Path(net).read_text().splitlines()[1:]:
                fields = line.split()
                if fields[3] == "0A" and int(fields[1].rsplit(":", 1)[1], 16) == self.args.nats_port:
                    raise DemoError("NATS port already occupied")
        self.remote(self.dc, {"op": "start", "role": "nats", "exe": "nats-server", "argv": ["-a", "127.0.0.1", "-p", str(self.args.nats_port), "-js", "-sd", str(self.work / "nats-store")]})
        deadline = time.monotonic() + 30
        while True:
            try:
                with socket.create_connection(("127.0.0.1", self.args.nats_port), timeout=2) as sock:
                    info = sock.makefile("rb").readline(8192)
                    if not info.startswith(b"INFO ") or json.loads(info[5:]).get("jetstream") is not True:
                        raise DemoError("NATS did not advertise JetStream")
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise DemoError("owned NATS startup timed out")
                time.sleep(0.1)
        url = f"nats://127.0.0.1:{self.args.nats_port}"
        started = utc()
        t0 = time.monotonic()
        for aid in AGENT_IDS:
            self.remote(self.dc, {"op": "start", "role": "agent-" + aid, "exe": "agent", "argv": agent_argv(self.work / "agent", str(self.work), aid, url, self.args.malicious_agent and aid == AGENT_IDS[-1])[1:]})
        if time.monotonic() - t0 >= 20:
            raise DemoError("Agent startup exceeded stream wait budget; stop owned processes")
        self.remote(self.dc, {"op": "start", "role": "coordinator", "exe": "coordinator", "argv": coordinator_argv(self.work / "coordinator", str(self.work), self.hosts, url, receipt["sender_port"])[1:]})
        proc = self.local.CHILDREN["coordinator"]
        killed, fault_errors = False, []
        fault = {"requested": bool(self.args.kill_receiver), "target_receiver": self.args.kill_receiver,
                 "stop_issued_utc": None, "stop_completed_utc": None, "stop_state": None,
                 "completed_chunks": None, "snapshot_utc": None,
                 "completed_chunks_scope": "last Receiver /status snapshot before stop request; not a post-stop count"}
        timed_out = False
        while proc.poll() is None:
            if time.monotonic() - t0 >= self.args.timeout:
                timed_out = True
                self.remote(self.dc, {"op": "stop", "role": "coordinator"})
                break
            if self.args.kill_receiver and fault["stop_issued_utc"] is None:
                victim = self.hosts[IDS.index(self.args.kill_receiver)]
                try:
                    urlstatus = victim.public_url.rstrip("/") + "/status?session_id=" + urllib.parse.quote(receipt["session_id"], safe="")
                    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(urlstatus, timeout=2) as response:
                        state = json.load(response)
                    snapshot_utc = utc()
                    if not isinstance(state, dict):
                        raise DemoError("fault trigger status must be a JSON object")
                    if state.get("session_id") != receipt["session_id"]:
                        raise DemoError("fault trigger status session mismatch")
                    completed_chunks = state.get("completed_chunks")
                    if type(completed_chunks) is not int or not 0 <= completed_chunks <= manifest["total_chunks"]:
                        raise DemoError("invalid fault trigger completed_chunks")
                    if self.args.after_chunks <= completed_chunks < manifest["total_chunks"]:
                        fault.update(completed_chunks=completed_chunks, snapshot_utc=snapshot_utc)
                        fault["stop_issued_utc"] = utc()
                        stopped = self.remote(victim, {"op": "stop", "role": "receiver"})
                        fault["stop_completed_utc"] = utc()
                        fault["stop_state"] = stopped.get("state")
                        killed = stopped.get("state") == "stopped"
                except (DemoError, OSError, ValueError) as exc:
                    fault_errors.append({"utc": utc(), "error": str(exc)})
            time.sleep(0.05)
        code = proc.wait(timeout=30)
        evidence_errors = []
        try:
            lane_ends = parse_lane_terminal_times(regular(self.work / "events.jsonl").read_text(encoding="utf-8"), receipt["session_id"], IDS)
        except (DemoError, OSError, ValueError, KeyError, TypeError) as exc:
            lane_ends = {rid: None for rid in IDS}
            evidence_errors.append({"source": "events.jsonl lane terminal times", "error": str(exc)})
        try:
            fault = finalize_fault_record(fault, lane_ends)
        except (DemoError, ValueError, KeyError, TypeError) as exc:
            fault.update(fault_effective=None, effectiveness_reason="invalid_fault_timing_evidence")
            evidence_errors.append({"source": "fault timing", "error": str(exc)})
        result = {"started_utc": started, "finished_utc": utc(), "elapsed_seconds": time.monotonic() - t0,
                  "coordinator_returncode": code, "timed_out": timed_out, "nats_sha256": sha256(nats),
                  "malicious_agent": self.args.malicious_agent, "kill_receiver": self.args.kill_receiver,
                  "after_chunks": self.args.after_chunks, "fault_triggered": killed, "fault_probe_errors": fault_errors,
                  "fault": fault, "fault_effective": fault["fault_effective"], "lane_ended_utc": lane_ends,
                  "timing_evidence_errors": evidence_errors,
                  "scenario": ("fault_isolation" if fault["fault_effective"] is True else "fault_not_effective")
                              if self.args.kill_receiver else ("malicious_agent" if self.args.malicious_agent else "normal")}
        write_json(self.work / "run-receipt.json", result)
        text = self.local_logs("coordinator")
        for line in text.splitlines():
            if "LANE_FINAL" in line or "LANE_SUMMARY" in line or "MULTI_RECEIVER_FINAL" in line:
                print(line)
        if timed_out or (self.args.kill_receiver and fault["fault_effective"] is not True):
            raise DemoError("run timed out or requested fault was not effective; inspect run-receipt.json")
        return code

    def local_logs(self, role):
        return "\n".join(regular(self.work / (role + suffix)).read_text(encoding="utf-8", errors="replace") for suffix in (".stdout.log", ".stderr.log"))

    def verify(self):
        prepared = self.prepared()
        run = read_json(self.work / "run-receipt.json")
        evidence_errors = []
        try:
            summaries = parse_lane_summaries(self.local_logs("coordinator"), IDS)
        except (DemoError, OSError, ValueError) as exc:
            summaries = {}
            evidence_errors.append({"source": "coordinator logs", "error": str(exc)})
        try:
            metrics = cache_metrics({aid: self.local_logs("agent-" + aid) for aid in AGENT_IDS}, IDS)
        except (DemoError, OSError, ValueError) as exc:
            metrics = cache_metrics({}, IDS)
            evidence_errors.append({"source": "agent cache logs", "error": str(exc)})
        try:
            timings = parse_lane_timings(regular(self.work / "events.jsonl").read_text(encoding="utf-8"), prepared["session_id"], IDS)
        except (DemoError, OSError, ValueError, KeyError) as exc:
            timings = {rid: None for rid in IDS}
            evidence_errors.append({"source": "events.jsonl lane timing", "error": str(exc)})
        consistent = set(summaries) == set(IDS) and ((run["coordinator_returncode"] == 0 and all(v["status"] == "verified" for v in summaries.values())) or (run["coordinator_returncode"] == 1 and any(v["status"] == "failed" for v in summaries.values())))
        report = {"utc": utc(), "hmac": "public demo value", "source_sha256": prepared["source_sha256"],
                  "session_id": prepared["session_id"], "config": self.config, "run": run, "cache": metrics,
                  "coordinator_status_consistent": consistent, "evidence_errors": evidence_errors, "lanes": {}}
        for host in self.hosts:
            error, actual = None, None
            PROGRESS.host(host.id, "run", "hashing output.bin (SHA-256)")
            try:
                hashed = self.remote(host, {"op": "hash", "name": "output.bin"})
                actual = hashed.get("sha256")
                if not hashed.get("exists") or not re.fullmatch(r"[0-9a-f]{64}", str(actual)):
                    raise DemoError("output missing or invalid SHA-256")
            except (DemoError, OSError, ValueError) as exc:
                error = str(exc)
            lane = summaries.get(host.id, {})
            passed = actual == prepared["source_sha256"] and lane.get("status") == "verified" and error is None and not run["timed_out"] and consistent and timings[host.id] is not None
            PROGRESS.host(host.id, "ok" if passed else "fail", ("output SHA-256 matches source" if actual == prepared["source_sha256"]
                                                                else "output SHA-256 unavailable" if actual is None else "output SHA-256 MISMATCH")
                          + ("" if passed else "; lane FAIL"))
            report["lanes"][host.id] = {"status": "PASS" if passed else "FAIL", "sha256": actual, "error": error,
                "lane_summary": lane or None, "elapsed_seconds": timings[host.id], "elapsed_scope": "Coordinator multi_receiver_session to this lane terminal event",
                "chunk_cache_hits": None, "chunk_cache_scope": "no independent per-lane counter; observed cumulative Agent snapshots below",
                "chunk_cache_agent_snapshots": metrics["lanes"][host.id]}
        write_json(self.work / "demo-report.json", report)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if all(row["status"] == "PASS" for row in report["lanes"].values()) else 1

    def dashboard_runtime(self, directory):
        """Build a DC-only runtime from this exact directory's verified push receipt."""
        target = private_dir(directory)
        if target != self.work and not (target.parent == self.work / "scenario-runs"
                and re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}", target.name)):
            raise DemoError("dashboard process directory is outside the base workdir")
        pushed = read_json(target / "push-receipt.json")
        pins = pushed.get("hosts", {}).get("r1", {})
        required = {"transferctl"}
        if pushed.get("verified") is not True or not required <= set(pins):
            raise DemoError("selected session needs its own verified session-enabled push receipt")
        if not all(isinstance(pins[name], str) and re.fullmatch(r"[0-9a-f]{64}", pins[name]) for name in required):
            raise DemoError("invalid dashboard executable SHA pin")
        check_hashes({name: sha256(regular(target / name)) for name in required},
                     {name: pins[name] for name in required})
        metadata_flags, follow_v1 = False, False
        if "build-info.txt" in pins:
            info = regular(target / "build-info.txt")
            check_hashes({info.name: sha256(info)}, {info.name: pins[info.name]})
            if info.stat().st_size > 16384:
                raise DemoError("dashboard build-info exceeds its bounded size")
            lines = info.read_text(encoding="utf-8").splitlines()
            metadata_flags = "session_metadata_flags=hosts-file,read-only-file" in lines
            follow_v1 = "session_follow_v1=true" in lines
        dc = Host(**{**vars(self.dc), "workdir": str(target)})
        return LocalDashboard(dc, target, pins["transferctl"], metadata_flags, follow_v1)

    def dashboard_owner(self):
        owner = self.work / "dashboard-receipt.json"
        if owner.exists() or owner.is_symlink():
            record = read_json(owner)
            # Older panel receipts used the base directory for their process.
            directory = Path(record.get("process_directory", str(self.work)))
            return self.dashboard_runtime(directory)
        if (self.work / "dashboard.pid.json").exists():
            return self.dashboard_runtime(self.work)
        return None

    def dashboard_stop(self, locked=False):
        if not locked:
            with dashboard_operation(self.work):
                return self.dashboard_stop(locked=True)
        runtime = self.dashboard_owner()
        if runtime is None:
            return {"role": "dashboard", "state": "not_started"}
        # This runtime contains r1 only; remote() executes its verified helper locally.
        return runtime.remote(runtime.dc, {"op": "stop", "role": "dashboard"})

    def dashboard_is_following(self):
        owner = self.dashboard_owner()
        if owner is None or not owner.follow_v1:
            return False
        status = owner.remote(owner.dc, {"op": "status", "role": "dashboard"})
        argv = status.get("record", {}).get("argv", [])
        return bool(status.get("alive") and "-follow-dir" in argv
                    and argv[argv.index("-follow-dir") + 1:][:1] == [str(self.work)])

    def dashboard(self, session_id=None, live=False):
        # Observation never invokes a Receiver host. Executable/PID/cwd stay in
        # the selected pushed session; the private token stays in the base.
        show_token = getattr(self.args, "show_token", False)
        require_token_terminal(show_token)
        if getattr(self.args, "stop", False):
            if show_token:
                raise DemoError("--show-token cannot be combined with --stop")
            result = self.dashboard_stop(locked=True)
            print(json.dumps(result, indent=2))
            return result
        replay = getattr(self.args, "replay", None)
        target, receipt = dashboard_target(self.work, session_id or replay, live=live or replay is None)
        runtime = self.dashboard_runtime(target)
        verify_mac = getattr(self.args, "verify_mac", False)
        if verify_mac:
            regular(target / "transfer-secret.txt")
        owner = self.dashboard_owner()
        if owner is not None:
            owned_status = owner.remote(owner.dc, {"op": "status", "role": "dashboard"})
            if owned_status.get("alive"):
                prior_argv = owned_status.get("record", {}).get("argv", [])
                follows = (owner.follow_v1 and "-follow-dir" in prior_argv
                           and prior_argv[prior_argv.index("-follow-dir") + 1:][:1] == [str(self.work)])
                if replay is not None or not follows or target == self.work:
                    raise DemoError("owned dashboard is already running in a fixed mode; stop it explicitly before changing modes")
                for flag, requested, default in (("-session-ttl", getattr(self.args, "session_ttl", None), "8h"),
                                                 ("-session-idle-timeout", getattr(self.args, "session_idle_timeout", None), "2h")):
                    actual = prior_argv[prior_argv.index(flag) + 1] if flag in prior_argv else default
                    if requested is not None and dashboard_duration_seconds(requested) != dashboard_duration_seconds(actual):
                        raise DemoError("running dashboard session duration differs; stop it explicitly before changing authentication settings")
                if verify_mac and "-secret-file" not in prior_argv:
                    raise DemoError("running dashboard has no MAC key; stop it explicitly before enabling MAC verification")
                dashboard_follow_pointer(self.work, target.name)
                dashboard_ready(owner)
                print("Reused owned live dashboard; current session: " + target.name)
                self.dashboard_access("-secret-file" in prior_argv, False)
                show_dashboard_token(self.work / "session-control-token.txt", show_token)
                return {"read_only": True, "reused": True, "session_directory": str(target),
                        "process_directory": str(owner.work), "pid": owned_status["record"]["pid"], "listen": "127.0.0.1:8788"}
        status = runtime.remote(runtime.dc, {"op": "status", "role": "dashboard"})
        if status.get("alive"):
            raise DemoError("an owned dashboard is already running; use its loopback URL")
        evidence = [target / ("dashboard" + suffix) for suffix in
                    (".pid.json", ".stdout.log", ".stderr.log")]
        owner_receipt = self.work / "dashboard-receipt.json"
        if owner_receipt.exists() or owner_receipt.is_symlink():
            evidence.append(owner_receipt)
        if any(path.exists() or path.is_symlink() for path in evidence):
            if any(path.exists() or path.is_symlink() for path in evidence
                   if path != owner_receipt) and not status.get("recorded"):
                raise DemoError("unowned dashboard evidence exists; preserve it for review")
            for path in evidence:
                if path.exists() or path.is_symlink():
                    regular(path)
            history = _private_subdirectory(self.work / "dashboard-history")
            archive = history / (dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + os.urandom(4).hex())
            archive.mkdir(mode=0o700)
            for path in evidence:
                if path.exists():
                    path.rename(archive / path.name)
        dashboard_port_available()
        dashboard_token(self.work / "session-control-token.txt")
        follow = replay is None and target != self.work and runtime.follow_v1
        if live and target != self.work and not follow:
            raise DemoError("legacy session binary cannot follow new scenarios; use a newly pushed candidate scene, preserving historical binaries")
        if follow:
            dashboard_follow_pointer(self.work, target.name)
        ttl, idle = getattr(self.args, "session_ttl", None), getattr(self.args, "session_idle_timeout", None)
        if (ttl is not None or idle is not None) and not runtime.follow_v1:
            raise DemoError("legacy binary does not advertise configurable session authentication")
        hosts = self.work / "scenario-records" / (target.name + ".hosts.json") if target != self.work else None
        if hosts is not None and runtime.metadata_flags:
            hosts = regular(hosts)
        else:
            hosts = None
        argv = dashboard_argv(target / "transferctl", str(self.work), str(target),
                              replay is not None and not live, receipt, verify_mac, hosts,
                              follow=follow, session_ttl=ttl, session_idle_timeout=idle)
        started = runtime.remote(runtime.dc, {"op": "start", "role": "dashboard", "exe": "transferctl", "argv": argv[1:]})
        result = {"utc": utc(), "read_only": True, "session_directory": str(target),
                  "process_directory": str(target), "replay": replay is not None and not live,
                  "verify_mac": verify_mac, "follow_v1": follow, "pid": started.get("pid"), "listen": "127.0.0.1:8788"}
        try:
            dashboard_ready(runtime)
            result["ready"] = True
            write_json(owner_receipt, result)
        except (DemoError, OSError, ValueError, subprocess.SubprocessError) as error:
            result["ready"] = False
            result["error_type"] = type(error).__name__
            try:
                result["cleanup"] = runtime.remote(runtime.dc, {"op": "stop", "role": "dashboard"}).get("state")
            except (DemoError, OSError, ValueError, subprocess.SubprocessError) as cleanup_error:
                result["cleanup_error_type"] = type(cleanup_error).__name__
                if not owner_receipt.exists():
                    write_json(owner_receipt, result)
                raise DemoError("dashboard startup and owned-child cleanup both failed; inspect private receipts") from cleanup_error
            if not owner_receipt.exists():
                write_json(owner_receipt, result)
            raise
        self.dashboard_access(verify_mac, not runtime.metadata_flags)
        show_dashboard_token(self.work / "session-control-token.txt", show_token)
        return result

    def dashboard_access(self, verify_mac, legacy):
        # No credential value enters these instructions or any receipt/URL.
        print("SSH tunnel: ssh -L 8788:127.0.0.1:8788 -p 53808 root@" + self.dc.ssh_host)
        print("Dashboard: http://127.0.0.1:8788/")
        if legacy:
            print("Legacy session binary: original embedded UI preserved; public OS metadata flags are unavailable. Use a newly pushed scenario for the updated interface.")
        print("Login: use the token from the DC base private file session-control-token.txt; do not share or log it")
        print("Integrity: " + ("event chain and audit MAC requested" if verify_mac else
                               "event chain only; audit MAC is not verified without --verify-mac"))

    def stop(self, keep_dashboard=False):
        results, errors = {}, []
        if not keep_dashboard:
            try:
                results["dashboard"] = self.dashboard_stop()
            except (DemoError, OSError, ValueError) as exc:
                errors.append({"host": "r1", "role": "dashboard", "error": str(exc)})
        # A scenario-only base needs no push/SSH to stop its local dashboard.
        if (self.work / "push-receipt.json").exists():
            # Only fixed role pid files; never process-name search or caller PIDs.
            for role in ("coordinator", "agent-a4", "agent-a3", "agent-a2", "agent-a1", "nats", "sender"):
                PROGRESS.host("r1", "run", "stopping " + role)
                try:
                    results[role] = self.remote(self.dc, {"op": "stop", "role": role})
                except (DemoError, OSError, ValueError) as exc:
                    errors.append({"host": "r1", "role": role, "error": str(exc)})
            for host in reversed(self.hosts):
                PROGRESS.host(host.id, "run", "stopping Receiver")
                try:
                    results[host.id + ":receiver"] = self.remote(host, {"op": "stop", "role": "receiver"})
                except (DemoError, OSError, ValueError) as exc:
                    errors.append({"host": host.id, "role": "receiver", "error": str(exc)})
                failed = any(row["host"] == host.id for row in errors)
                PROGRESS.host(host.id, "fail" if failed else "ok", "some owned stops failed" if failed
                              else "owned roles stopped" if host.id == "r1" else "Receiver stopped")
        print(json.dumps({"results": results, "errors": errors}, indent=2))
        if errors:
            raise DemoError("some owned process stops failed; no unrelated process was signalled")

    def collect(self):
        evidence = self.work / "evidence"
        evidence.mkdir(mode=0o700)
        receipt = {"utc": utc(), "hosts": {}, "errors": []}
        names = ["receiver.stdout.log", "receiver.stderr.log", "output.bin.ledger.json"]
        for host in self.hosts:
            target = evidence / host.id
            target.mkdir(mode=0o700)
            PROGRESS.host(host.id, "run", "collecting Receiver logs and ledger")
            try:
                # Do not collect live mutable ledgers/logs as if they were a consistent snapshot.
                if self.remote(host, {"op": "status", "role": "receiver"})["alive"]:
                    raise DemoError("stop owned Receiver before collect")
                listing = self.remote(host, {"op": "collect", "names": names})
                rows = files_by_name(listing["files"], names)
                for name in names:
                    row = rows[name]
                    if not row.get("exists"):
                        receipt["errors"].append({"host": host.id, "file": name, "error": "missing evidence"})
                        continue
                    dest = target / name
                    self.fetch(host, name, dest)
                    check_hashes({name: sha256(dest)}, {name: row["sha256"]})
                receipt["hosts"][host.id] = rows
            except (DemoError, OSError, ValueError) as exc:
                receipt["errors"].append({"host": host.id, "error": str(exc)})
            failed = any(row.get("host") == host.id for row in receipt["errors"])
            PROGRESS.host(host.id, "fail" if failed else "ok", "evidence incomplete" if failed else "evidence SHA-256 verified")
        write_json(evidence / "collect-receipt.json", receipt)
        if receipt["errors"]:
            raise DemoError("evidence collection incomplete; collect-receipt.json records every error")
        print("collect: receiver logs and ledgers only; no private keyrings or output files")


WINDOWS_USER_POLICY = r'''$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$before=Get-ExecutionPolicy -Scope CurrentUser
foreach($scope in @('MachinePolicy','UserPolicy')){
 $policy=Get-ExecutionPolicy -Scope $scope
 if($policy -notin @('Undefined','RemoteSigned')){throw 'incompatible managed execution policy; operator review required'}
}
if($before -eq 'RemoteSigned'){$state='unchanged'}
elseif($before -in @('Undefined','Restricted')){
 Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned -Force -ErrorAction Stop
 $state='user_policy_set'
}else{throw 'different CurrentUser execution policy; operator review required'}
if((Get-ExecutionPolicy -Scope CurrentUser) -ne 'RemoteSigned'){throw 'CurrentUser policy verification failed'}
@{ok=$true;state=$state;policy='RemoteSigned'}|ConvertTo-Json -Compress
'''


SCENARIO_DIR_LINUX = r'''import json,os,re,stat,sys
r=json.load(sys.stdin);base=r['workdir'];name=r['name']
assert re.fullmatch(r'[0-9TZ-]+-[0-9a-f]{8}',name), 'invalid session directory name'
assert os.path.isabs(base) and os.path.realpath(base)==base, 'noncanonical base'
s=os.lstat(base)
assert stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700, 'private owned base required'
parent=os.path.join(base,'scenario-runs')
if not os.path.lexists(parent):os.mkdir(parent,0o700)
s=os.lstat(parent)
assert stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700, 'private run parent required'
target=os.path.join(parent,name);os.mkdir(target,0o700)
print(json.dumps({'ok':True,'path':target,'old_files_removed':False}))
'''


SCENARIO_DIR_WINDOWS = r'''$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$r=[Console]::In.ReadToEnd()|ConvertFrom-Json
if($r.name -cnotmatch '^[0-9TZ-]+-[0-9a-f]{8}$'){throw 'invalid session directory name'}
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
function Test-PrivateDirectory([string]$Path){
 $p=[IO.Path]::GetFullPath($Path);if($p -cne $Path){throw 'noncanonical path'}
 $cursor=$p
 while($cursor){$i=Get-Item -LiteralPath $cursor -Force;if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'reparse path'};$cursor=[IO.Path]::GetDirectoryName($cursor)}
 $i=Get-Item -LiteralPath $p -Force;if(-not $i.PSIsContainer){throw 'directory required'}
 $a=Get-Acl -LiteralPath $p
 if(-not $a.AreAccessRulesProtected -or $a.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid.Value){throw 'private owner/DACL required'}
 $owners=@()
 foreach($e in $a.Access){$s=$e.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
  if($s -notin @($sid.Value,'S-1-5-18') -or $e.AccessControlType -ne 'Allow' -or $e.IsInherited -or ($e.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -ne [Security.AccessControl.FileSystemRights]::FullControl){throw 'private ACL required'};$owners+=$s}
 if($sid.Value -notin $owners -or 'S-1-5-18' -notin $owners){throw 'both private principals required'}
}
function New-PrivateDirectory([string]$Path){
 if(Test-Path -LiteralPath $Path){throw 'session destination exists'}
 $d=New-Item -ItemType Directory -Path $Path -ErrorAction Stop
 $a=[Security.AccessControl.DirectorySecurity]::new();$a.SetOwner($sid);$a.SetAccessRuleProtection($true,$false)
 $inherit=[Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
 foreach($s in @($sid.Value,'S-1-5-18')){$a.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($s),[Security.AccessControl.FileSystemRights]::FullControl,$inherit,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))}
 $d.SetAccessControl($a);Test-PrivateDirectory $Path
}
Test-PrivateDirectory $r.workdir
$parent=Join-Path $r.workdir 'scenario-runs'
if(Test-Path -LiteralPath $parent){Test-PrivateDirectory $parent}else{New-PrivateDirectory $parent}
$target=Join-Path $parent $r.name;New-PrivateDirectory $target
@{ok=$true;path=$target;old_files_removed=$false}|ConvertTo-Json -Compress
'''


def _private_subdirectory(path):
    path = Path(path)
    if not path.exists():
        path.mkdir(mode=0o700)
    return private_dir(path)


def enroll(args):
    data = enrollment.decode_registration(args.registration)
    row = enrollment.host_row(data)
    if args.dry_run:
        print(json.dumps({"dry_run": True, "host": row, "fingerprints": [k["fingerprint"] for k in data["host_keys"]],
              "steps": ["compare all live host keys with out-of-band public keys", "pin matching keys atomically",
                        "public-key read-only check", "Windows CurrentUser policy if needed", "local DC MTU probe", "atomic hosts entry"],
              "trust_source": "operator target-console registration; checksum detects corruption only"}, indent=2))
        return 0
    hosts_path = regular(Path(args.hosts).absolute())
    existing = enrollment.strict_json(hosts_path.read_text(encoding="utf-8"))
    hosts = validate_hosts(existing, require_all=False)
    dc = next((h for h in hosts if h.id == "r1"), None)
    if dc is None:
        raise DemoError("bootstrap DC first: hosts.json must contain the local r1 entry")
    context = object.__new__(Demo)
    context.dc = dc
    context.ensure_dc()
    private_dir(dc.workdir)
    # Reject a conflicting existing entry before a network command or pin update.
    prospective = {"hosts": [dict(vars(h)) for h in hosts if h.id != row["id"]] + [row]}
    validate_hosts(prospective, require_all=False)
    previous = next((dict(vars(h)) for h in hosts if h.id == row["id"]), None)
    if previous is not None and previous != row:
        raise DemoError("existing different host entry; refusing enrollment")
    mtu_config = regular(Path(args.mtu_config).absolute())
    if os.geteuid() != 0 and not args.mtu_sudo:
        raise DemoError("MTU setup requires local DC root or explicit --mtu-sudo (noninteractive local sudo)")
    helper = regular(Path(__file__).resolve().parent / "host-bootstrap" / "bootstrap-dc.sh")
    records = _private_subdirectory(hosts_path.parent / "enroll-evidence")
    code_id = hashlib.sha256(args.registration.encode("ascii")).hexdigest()[:20]
    with enrollment.config_lock(hosts_path.with_name(".enrollment-transaction")):
        scanned = subprocess.run(enrollment.scan_command(data), text=True, capture_output=True, timeout=45, check=False)
        if scanned.returncode:
            raise DemoError("host-key comparison failed; no host pin installed")
        enrollment.compare_scan(data, scanned.stdout)
        enrollment.pin_known_hosts(Path(args.known_hosts).absolute(), data, scanned.stdout)
        transport = SSHTransport(Path(args.known_hosts).absolute(), Path(args.identity_public).absolute())
        context.transport = transport
        host = Host(**row)
        check = context.read_only(host, port=data["receiver_port"])
        policy = None
        if host.os == "windows":
            policy = decode_response(host.id, "user_execution_policy", *transport.execute_result(
                transport.ssh_argv(host, powershell_command(WINDOWS_USER_POLICY))))
            if policy.get("ok") is not True or policy.get("policy") != "RemoteSigned":
                raise DemoError("Windows user execution policy verification failed")
        target = records / (host.id + "-" + code_id + ".target.json")
        target_bytes = (json.dumps({"host": host.ssh_host}) + "\n").encode()
        if target.exists():
            if regular(target).read_bytes() != target_bytes:
                raise DemoError("different existing MTU target evidence")
        else:
            write_file(target, target_bytes)
        # Runs locally on DC. This never invokes a remote host configuration command.
        mtu_argv = (["sudo", "-n", "--"] if args.mtu_sudo else []) + ["bash", str(helper), "mtu", "--config", str(mtu_config), "--target-config", str(target)]
        probe = subprocess.run(mtu_argv,
                               text=True, capture_output=True, timeout=240, check=False)
        write_file(records / (host.id + "-" + code_id + "-" + str(time.time_ns()) + ".mtu.log"),
                   (probe.stdout + "\n" + probe.stderr).encode("utf-8"))
        if probe.returncode:
            raise DemoError("local DC MTU setup failed; hosts entry not installed; inspect enroll-evidence")
        changed = enrollment.update_hosts(hosts_path, row, lambda value: validate_hosts(value, require_all=False))
        receipt = {"utc": utc(), "host_id": host.id, "registration_sha256": hashlib.sha256(args.registration.encode("ascii")).hexdigest(),
                   "fingerprints": [k["fingerprint"] for k in data["host_keys"]], "read_only_check": check,
                   "windows_user_policy": policy, "hosts_entry_changed": changed, "mtu_exit_code": probe.returncode,
                   "remote_host_configuration_changed": False, "lockdown_authorized_by_login_check": True}
        write_json(records / (host.id + "-" + code_id + "-" + str(time.time_ns()) + ".receipt.json"), receipt)
    print("enroll: pinned host keys matched the console registration and public-key login passed. 可以运行 lockdown。")
    print("Next: finish enrolling r2/r3, then run demo.py check with the same configuration files.")
    return 0


def create_scenario_directory(demo, host, name):
    PROGRESS.host(host.id, "run", "creating fresh scenario directory")
    demo.read_only(host)
    request = json.dumps({"workdir": host.workdir, "name": name})
    if host.id == "r1":
        result = subprocess.run([sys.executable, "-E", "-c", SCENARIO_DIR_LINUX], input=request,
                                text=True, capture_output=True, check=False)
        response = decode_response(host.id, "scenario_directory", result.returncode, result.stdout, result.stderr)
    else:
        command = "python3 -E -c " + shlex.quote(SCENARIO_DIR_LINUX) if host.os == "linux" else powershell_command(SCENARIO_DIR_WINDOWS)
        response = decode_response(host.id, "scenario_directory", *demo.transport.execute_result(demo.transport.ssh_argv(host, command), request))
    expected = str((PurePosixPath if host.os == "linux" else PureWindowsPath)(host.workdir) / "scenario-runs" / name)
    if response.get("ok") is not True or response.get("path") != expected or response.get("old_files_removed") is not False:
        raise DemoError("new scenario workdir response mismatch")
    PROGRESS.host(host.id, "ok", "fresh scenario directory created")
    return {**vars(host), "workdir": expected}


def scenario_expected(report, scenario):
    lanes = report.get("lanes", {})
    if set(lanes) != set(IDS):
        return False
    run = report.get("run", {})
    if scenario == "kill-r3":
        return (run.get("fault_effective") is True and run.get("coordinator_returncode") == 1
                and all(lanes[rid].get("status") == "PASS" for rid in ("r1", "r2"))
                and lanes["r3"].get("status") == "FAIL"
                and (lanes["r3"].get("lane_summary") or {}).get("reason") == "receiver_unreachable")
    return run.get("coordinator_returncode") == 0 and all(lanes[rid].get("status") == "PASS" for rid in IDS)


STAGE_LABELS = {"push": "push", "keygen": "keygen", "prepare": "prepare", "start_receivers": "start receivers",
                "run": "transfer", "verify": "verify (whole-file SHA-256 on each host)", "stop": "stop",
                "collect": "collect evidence"}


def staged(tool, phase, dashboard=False):
    """Run one phase under its display stage; return value and exceptions are unchanged."""
    with PROGRESS.stage(STAGE_LABELS.get(phase, phase)) as step:
        if phase == "run":
            with PROGRESS.transfer_panel(tool.work, IDS, AGENT_IDS, dashboard):
                code = tool.run()
        else:
            code = getattr(tool, phase)()
        step.done(code)
    return code


PREPARED_POINTER = "prepared-current.json"
SCENARIO_ID = r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}"


def scenario_child(args, snapshot, source, kind):
    """Runtime for one scenario directory; Demo() re-checks its push receipt against the hosts snapshot."""
    values = dict(vars(args))
    values.update(hosts=str(snapshot), source=source, command="scenario",
                  malicious_agent=kind == "malicious", kill_receiver="r3" if kind == "kill-r3" else None,
                  after_chunks=args.after_chunks if kind == "kill-r3" else None)
    return Demo(argparse.Namespace(**values))


def prepared_scenario(demo):
    """Return (scenario ID, prepare receipt, pointer path) of the single pending prepared scene, or None."""
    records = demo.work / "scenario-records"
    pointer = records / PREPARED_POINTER
    if not (pointer.exists() or pointer.is_symlink()):
        return None
    data = read_json(pointer)
    if (not isinstance(data, dict) or set(data) != {"schema", "scenario_id"}
            or data["schema"] != "capstone-scenario-prepared-v1"
            or re.fullmatch(SCENARIO_ID, str(data["scenario_id"])) is None):
        raise DemoError("invalid prepared-scenario pointer")
    name = data["scenario_id"]
    receipt = read_json(records / (name + ".prepare.receipt.json"))
    if receipt.get("prepared") is not True or receipt.get("errors") or receipt.get("session_directory") != name:
        raise DemoError("prepared-scenario receipt does not record a successful prepare")
    if (records / (name + ".receipt.json")).exists():
        raise DemoError("prepared scenario was already consumed")
    return name, receipt, pointer


def discard_prepared(demo, result):
    """Stop and collect a prepared scene that will not be transferred, so its owned processes never linger."""
    found = prepared_scenario(demo)
    if found is None:
        return
    name, receipt, pointer = found
    pointer.unlink()
    records = demo.work / "scenario-records"
    record = {"utc": utc(), "scenario_id": name, "action": "discard_prepared", "phases": [], "errors": []}
    try:
        child = scenario_child(demo.args, records / (name + ".hosts.json"), receipt.get("source"), "normal")
        for phase in ("stop", "collect"):
            try:
                with PROGRESS.stage(STAGE_LABELS[phase]):
                    if phase == "stop":
                        child.stop(keep_dashboard=True)
                    else:
                        child.collect()
                record["phases"].append({"name": phase, "returncode": 0})
            except (DemoError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
                record["errors"].append({"phase": phase, "error": f"{type(exc).__name__}: {exc}"})
    except (DemoError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        record["errors"].append({"phase": "load", "error": f"{type(exc).__name__}: {exc}"})
    record["finished_utc"] = utc()
    write_json(records / (name + ".discard.receipt.json"), record)
    result["phases"].append({"name": "discard_prepared", "scenario_id": name, "errors": len(record["errors"])})
    if record["errors"]:
        raise DemoError("discarding the prepared scenario failed; inspect its discard receipt")


def run_scenario(demo):
    args = demo.args
    if args.scenario == "discard":
        result = {"utc": utc(), "scenario": "discard", "phases": [], "errors": []}
        try:
            with PROGRESS.stage("discard prepared scenario"):
                discard_prepared(demo, result)
        except (DemoError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
            result["errors"].append({"phase": "discard", "error": f"{type(exc).__name__}: {exc}"})
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if not result["errors"] else 20
    prepare_only, use_prepared = args.scenario == "prepare", bool(getattr(args, "prepared", False))
    if use_prepared and args.source:
        raise DemoError("the source file is fixed when the scene is prepared; omit --source with --prepared")
    source = None if use_prepared else args.source or os.environ.get("SRC")
    if source:
        source = str(regular(Path(source).absolute()))
    nats = regular(Path(args.nats_server).absolute())
    if nats != demo.work / "nats-server":
        raise DemoError("scenario NATS must be the verified bootstrap binary in the base DC workdir")
    if args.scenario == "kill-r3" and (args.after_chunks is None or args.after_chunks <= 0):
        raise DemoError("kill-r3 requires a positive --after-chunks")
    records = _private_subdirectory(demo.work / "scenario-records")
    prepared = None
    if use_prepared:
        prepared = prepared_scenario(demo)
        if prepared is None:
            raise DemoError("no prepared scenario is pending; run 'scenario prepare' first")
        name, source = prepared[0], prepared[1].get("source")
    else:
        name = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + os.urandom(4).hex()
    result = {"utc": utc(), "scenario": args.scenario, "session_directory": name,
              "old_workdirs_retained": {h.id: h.workdir for h in demo.hosts}, "old_files_removed": False,
              "source": source, "source_selection": "prepared scene" if use_prepared else "--source" if args.source else "SRC" if source else "public default fixture",
              "phases": [], "errors": [], "fault_effective": None, "expected_outcome": False}
    if use_prepared:
        result.update(prepared_utc=prepared[1].get("utc"), phases=list(prepared[1].get("phases", [])))
    child = None
    keep_running = False
    try:
        if use_prepared:
            with PROGRESS.stage("load prepared scenario"):
                child = scenario_child(args, records / (name + ".hosts.json"), source, args.scenario)
                PROGRESS.console_log(child.work)
                result["new_workdirs"] = {h.id: h.workdir for h in child.hosts}
                destination = child.work / "nats-server"
                check_hashes({"nats-server": sha256(regular(destination))}, {"nats-server": sha256(nats)})
                child.args.nats_server = str(destination)
                # Single use: consumed once the scene loads, before the transfer; a failed run needs a fresh prepare.
                prepared[2].unlink()
            if getattr(args, "dashboard", False):
                with PROGRESS.stage("dashboard"), PROGRESS.passthrough():
                    with dashboard_operation(demo.work):
                        demo.dashboard(session_id=name, live=True)
                result["phases"].append({"name": "dashboard", "returncode": 0})
        else:
            with PROGRESS.stage("preflight"):
                if (demo.work / "push-receipt.json").exists() or (demo.work / "dashboard-receipt.json").exists():
                    demo.stop(keep_dashboard=True)
                discard_prepared(demo, result)
                result["phases"].append("archive: prior workdirs retained; owned previous processes stopped")
                rows = [create_scenario_directory(demo, host, name) for host in demo.hosts]
                snapshot = records / (name + ".hosts.json")
                write_json(snapshot, {"hosts": rows})
                child = scenario_child(args, snapshot, source, args.scenario)
                PROGRESS.console_log(child.work)
                result["new_workdirs"] = {h.id: h.workdir for h in child.hosts}
                # Copy only this already verified public executable; no key or output copy.
                destination = child.work / "nats-server"
                write_file(destination, nats.read_bytes())
                os.chmod(destination, 0o700)
                check_hashes({"nats-server": sha256(destination)}, {"nats-server": sha256(nats)})
                child.args.nats_server = str(destination)
        phases = (("push", "keygen", "prepare", "start_receivers") if prepare_only else ("run", "verify") if use_prepared
                  else ("push", "keygen", "prepare", "start_receivers", "run", "verify"))
        for phase in phases:
            dashboard_on = any(isinstance(row, dict) and row.get("name") == "dashboard" for row in result["phases"])
            code = staged(child, phase, dashboard_on)
            result["phases"].append({"name": phase, "returncode": code if type(code) is int else 0})
            if phase == "push" and (getattr(args, "dashboard", False) or demo.dashboard_is_following() is True):
                with PROGRESS.stage("dashboard"), PROGRESS.passthrough():
                    with dashboard_operation(demo.work):
                        demo.dashboard(session_id=name, live=True)
                result["phases"].append({"name": "dashboard", "returncode": 0})
        if prepare_only:
            result["prepared"] = keep_running = True
        else:
            report = read_json(child.work / "demo-report.json")
            result["fault_effective"] = report["run"].get("fault_effective")
            result["expected_outcome"] = scenario_expected(report, args.scenario)
            if not result["expected_outcome"]:
                result["errors"].append({"phase": "expected_outcome", "error": "scenario outcome did not match its assertions"})
    except (DemoError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        result["errors"].append({"phase": "scenario", "error": f"{type(exc).__name__}: {exc}"})
    finally:
        # A successfully prepared scene keeps its owned Sender/Receivers running for the later transfer.
        if child is not None and (child.work / "push-receipt.json").exists() and not keep_running:
            for phase in ("stop", "collect"):
                try:
                    with PROGRESS.stage(STAGE_LABELS[phase]):
                        if phase == "stop":
                            child.stop(keep_dashboard=True)
                        else:
                            getattr(child, phase)()
                    result["phases"].append({"name": phase, "returncode": 0})
                except (DemoError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
                    result["errors"].append({"phase": phase, "error": f"{type(exc).__name__}: {exc}"})
            receipt = child.work / "run-receipt.json"
            if receipt.exists():
                try:
                    result["fault_effective"] = read_json(receipt).get("fault_effective")
                except (DemoError, OSError, ValueError, KeyError) as exc:
                    result["errors"].append({"phase": "fault_receipt", "error": f"{type(exc).__name__}: {exc}"})
        result["finished_utc"] = utc()
        write_json(records / (name + (".prepare.receipt.json" if prepare_only else ".receipt.json")), result)
        if keep_running:
            # Written only after the prepare receipt exists; the transfer side verifies both.
            enrollment.atomic_bytes(records / PREPARED_POINTER, (json.dumps(
                {"schema": "capstone-scenario-prepared-v1", "scenario_id": name}, sort_keys=True) + "\n").encode())
        print("scenario fault_effective=" + json.dumps(result["fault_effective"]))
        print(json.dumps(result, indent=2, ensure_ascii=False))
        if child is not None and not prepare_only:
            PROGRESS.summary(child.work, IDS, AGENT_IDS)
    succeeded = result.get("prepared") is True if prepare_only else result["expected_outcome"]
    return 0 if succeeded and not result["errors"] else 20


def parser():
    p = argparse.ArgumentParser(description="User-operated one-to-many demo deploy (public demo HMAC)")
    p.add_argument("--hosts", required=True)
    p.add_argument("--known-hosts", required=True)
    p.add_argument("--identity-public", required=True, help="public .pub selector for the dedicated key already in ssh-agent")
    p.add_argument("--dist", required=True)
    p.add_argument("--progress", choices=("auto", "live", "plain", "off"), default="auto",
                   help="terminal progress display only; never changes results (auto: live on a TTY, plain lines every 5 s otherwise)")
    p.add_argument("--present", action="store_true",
                   help="presentation display: hide paths, user/host names, addresses and scenario IDs; show hosts as r1 (OS)")
    sub = p.add_subparsers(dest="command", required=True)
    for name in ("check", "push", "keygen", "start-receivers", "verify", "stop", "collect"):
        sub.add_parser(name)
    prep = sub.add_parser("prepare")
    prep.add_argument("--source")
    prep.add_argument("--sender-port", type=int, default=29000)
    run = sub.add_parser("run")
    run.add_argument("--nats-server", required=True)
    run.add_argument("--nats-port", type=int, default=24222)
    run.add_argument("--timeout", type=int, default=600)
    run.add_argument("--kill-receiver", choices=["r3"])
    run.add_argument("--after-chunks", type=int)
    run.add_argument("--malicious-agent", action="store_true")
    panel = sub.add_parser("dashboard")
    panel_mode = panel.add_mutually_exclusive_group()
    panel_mode.add_argument("--replay", help="exact scenario ID below the base workdir")
    panel_mode.add_argument("--stop", action="store_true", help="stop only the owned DC-local dashboard")
    panel.add_argument("--verify-mac", action="store_true", help="pass the session secret FILE for audit MAC verification; never read or print its value")
    panel.add_argument("--show-token", action="store_true", help="print the login credential once, only in the current trusted terminal")
    panel.add_argument("--session-ttl", help="absolute login duration, positive whole s/m/h up to 24h (default 8h)")
    panel.add_argument("--session-idle-timeout", help="authenticated activity idle duration, positive whole s/m/h up to 24h (default 2h)")
    export = sub.add_parser("export-session")
    export.add_argument("scenario_id")
    export.add_argument("--out", required=True, help="new public ZIP path; never overwrites an existing file")
    publish = sub.add_parser("publish-replay", help="verify and sanitize local recorded scenarios for static publication; no host access")
    publish.add_argument("scenario_id", nargs="?")
    publish.add_argument("--batch-file", help="local JSON file with explicit per-scenario labels, kind and narrative order")
    publish.add_argument("--title", default="")
    publish.add_argument("--description", default="")
    publish.add_argument("--kind", choices=("demo", "debugging-case"))
    publish.add_argument("--order", type=int, choices=range(4))
    publish.add_argument("--site", default=str(Path(__file__).resolve().parents[2] / "site"))
    add = sub.add_parser("enroll")
    add.add_argument("registration")
    add.add_argument("--mtu-config", required=True)
    add.add_argument("--mtu-sudo", action="store_true", help="use local noninteractive sudo only for the DC MTU helper")
    add.add_argument("--dry-run", action="store_true")
    scenario = sub.add_parser("scenario")
    scenario.add_argument("scenario", choices=("normal", "malicious", "kill-r3", "prepare", "discard"),
                          help="prepare: stage push..start-receivers and keep it; discard: stop/collect a prepared scene")
    scenario.add_argument("--prepared", action="store_true", help="run only transfer/verify/stop/collect on the scene from 'scenario prepare'")
    scenario.add_argument("--source")
    scenario.add_argument("--sender-port", type=int, default=29000)
    scenario.add_argument("--nats-server", required=True)
    scenario.add_argument("--nats-port", type=int, default=24222)
    scenario.add_argument("--timeout", type=int, default=600)
    scenario.add_argument("--after-chunks", type=int)
    scenario.add_argument("--dashboard", action="store_true", help="start the local live view after push and keep it available after the scenario")
    scenario.add_argument("--show-token", action="store_true", help="with --dashboard, print its credential once in the current trusted terminal")
    scenario.add_argument("--session-ttl")
    scenario.add_argument("--session-idle-timeout")
    return p


def display_context(demo):
    """Display-only: values --present must hide, and the fallback console-log directory."""
    try:
        values = [v for h in demo.hosts for v in (h.ssh_host, h.ssh_user, h.workdir, urllib.parse.urlsplit(h.public_url).hostname or "")]
        values += [socket.gethostname(), os.environ.get("USER", ""), os.environ.get("LOGNAME", "")]
        PROGRESS.sensitive_values(values)
        PROGRESS.console_log(demo.work, fallback=True)
    except Exception:
        pass


def main(argv=None):
    args = parser().parse_args(argv)
    global PROGRESS
    if progress is not None:
        PROGRESS = progress.create(args.progress, getattr(args, "present", False))
    try:
        try:
            if sys.platform != "linux":
                raise DemoError("deployment CLI must be run by the user on the Linux DC")
            os.umask(0o077)
            if args.command == "export-session":
                import session_export
                base = private_dir(load_hosts(Path(args.hosts))[0].workdir)
                result = session_export.export_session(base, args.scenario_id, Path(args.out).absolute())
                print(json.dumps(result, indent=2))
                return 0
            if args.command == "publish-replay":
                import replay_publish
                if bool(args.scenario_id) == bool(args.batch_file):
                    raise DemoError("choose exactly one recorded scenario or --batch-file")
                if args.batch_file and (args.title or args.description or args.kind is not None or args.order is not None):
                    raise DemoError("batch metadata must be supplied only in its batch file")
                base = private_dir(load_hosts(Path(args.hosts))[0].workdir)
                selection = replay_publish.load_batch(Path(args.batch_file)) if args.batch_file else args.scenario_id
                result = replay_publish.publish_replay(base, selection, Path(args.site).absolute(),
                                                      title=args.title, description=args.description,
                                                      transferctl=Path(args.dist).absolute() / "linux" / "transferctl",
                                                      kind=args.kind, order=args.order)
                print(json.dumps(result, indent=2))
                return 0
            if args.command == "enroll":
                return enroll(args)
            if args.command == "prepare" and not 1 <= args.sender_port <= 65535:
                raise DemoError("invalid Sender port")
            if args.command == "run":
                if not 1 <= args.nats_port <= 65535 or args.timeout <= 0 or bool(args.kill_receiver) != (args.after_chunks is not None):
                    raise DemoError("invalid run ports/budget/fault arguments")
            if args.command == "scenario" and (not 1 <= args.sender_port <= 65535 or not 1 <= args.nats_port <= 65535 or args.timeout <= 0):
                raise DemoError("invalid scenario ports/budget")
            if getattr(args, "present", False) and args.progress == "off":
                raise DemoError("--present needs a progress display; use --progress auto, live or plain")
            if args.command == "scenario" and (args.scenario in ("prepare", "discard") and (args.prepared or args.after_chunks is not None)
                                               or args.prepared and args.scenario not in ("normal", "malicious", "kill-r3")):
                raise DemoError("--prepared selects normal, malicious or kill-r3; prepare/discard take no fault options")
            if args.command == "scenario" and not args.dashboard and any(getattr(args, name) for name in ("show_token", "session_ttl", "session_idle_timeout")):
                raise DemoError("dashboard authentication options require scenario --dashboard")
            if args.command in {"dashboard", "scenario"}:
                require_token_terminal(getattr(args, "show_token", False))
            demo = Demo(args)
            demo.ensure_dc()
            display_context(demo)
            if args.command == "check":
                demo.check()
                return 0
            import fcntl
            # Live observation can start while a run holds the transfer operation lock.
            lockpath = demo.work / (".dashboard.lock" if args.command == "dashboard" else ".demo.lock")
            fd = os.open(lockpath, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "r+") as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise DemoError("another demo command owns the DC workdir lock")
                command = args.command.replace("-", "_")
                if args.command == "scenario":
                    result = run_scenario(demo)
                elif command in STAGE_LABELS:
                    result = staged(demo, command)
                else:
                    result = getattr(demo, command)()
                return result if type(result) is int else 0
        except (DemoError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
            print(f"STOP [{utc()}] {type(exc).__name__}: {exc}", file=sys.stderr)
            return 20
    finally:
        PROGRESS.close()


if __name__ == "__main__":
    sys.exit(main())
