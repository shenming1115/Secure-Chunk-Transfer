"""S2 supplement, CP1 topology (T01, T02; lock record 13.21-T): DC-side support.

Pre-registration section 4.5: the Sender, Coordinator, Receiver and NATS run
on DC; the four Agents run on CP2222 (same data centre, same L2 segment).
No SG batch is involved. Everything here is used only by the topology kinds
("s2-supplement-topology", "s2-supplement-topology-pilot"); the formal kinds
and the netem supplement never reach it.

Contents:
  * kinds, the topology pilots 63-68 (registered after the lock, 13.21-T),
    pilot_row(), the budget appendix S2-TOPOLOGY-PARAMETERS.json;
  * the DC topology configuration /root/capstone-demo/s2/topology/topology.json
    (CP2222 address, SSH port, the SHA-256 values the CP2222 installation must
    show); addresses never appear in code;
  * the per-run NATS configuration (TLS with client-certificate mapping,
    verify_and_map; one shared agent certificate, reported as a limitation),
    and the validity criterion "no permission violation in nats.log";
  * precreate_tls: the frozen precreate (dc_support.precreate/js_api) over
    TLS. The application bytes it writes (CONNECT, SUB, PUB with the frozen
    jetstream-create-wire.json body) are byte-identical to the frozen
    function's (tested on a fake NATS server);
  * listener_ready_topology: <DC>:4222/9000/9001 listener check on recorded
    `ss -H -lntp` output (one listener, DC address, the registered PID);
  * the route criterion: `ip -4 route get <CP2222>` has "mtu lock 1400" and
    no "via", the same before and after each run;
  * the control channel client (forced-command SSH to cp2_agents.py).
"""
import base64
import hashlib
import io
import json
import math
import re
import socket
import ssl
import subprocess
import tarfile
import time
import uuid
from pathlib import Path, PurePosixPath

import s2_conditions as C
from common import DC, EvidenceError, need, positive, utc

KIND = "s2-supplement-topology"
PILOT_KIND = "s2-supplement-topology-pilot"
KINDS = (KIND, PILOT_KIND)
BUDGET_CLASS = "cp1-topology"
CONDITIONS = ("T01", "T02")
PARAMETERS = "S2-TOPOLOGY-PARAMETERS.json"
PARAMETERS_SCHEMA = "s2-topology-parameters-v1"
# Own attempt root (review 2026-11-11): never shared with the formal runs
# (attempts) or the netem supplement (attempts-supplement); s2_supplement
# .check_attempt_parent enforces all three ways.
ATTEMPT_PARENT_NAME = "attempts-topology"
TOPOLOGY_DIR = Path("/root/capstone-demo/s2/topology")
CONFIG_PATH = TOPOLOGY_DIR / "topology.json"
CONFIG_SCHEMA = "s2-topology-config-v1"
PKI_DIR = TOPOLOGY_DIR / "pki"
SSH_DIR = TOPOLOGY_DIR / "ssh"
SSH_KEY = SSH_DIR / "cp2_ed25519"
KNOWN_HOSTS = SSH_DIR / "known_hosts"
CP2_BASE = "/root/capstone-s2-cp2"
PORTS = (4222, 9000, 9001)
BATCH_ID = re.compile(r"fl2tp[A-Za-z0-9]+")
COORDINATOR_SUBJECT = "CN=s2-topology-coordinator"
AGENT_SUBJECT = "CN=s2-topology-agent"
REMOTE_STATUS_SECONDS = 5
assert {c["condition_id"]: c["budget_class"] for c in C.CONDITIONS if c["phase"] == "6-cp1-topology"} == \
    {"T01": BUDGET_CLASS, "T02": BUDGET_CLASS}

# Pilots 63-68 (review 2026-11-10, decision 7): three per condition, one
# combined budget class, seeds by the pre-registered pilot seed rule
# (s2_conditions.pilot_seed: 26100000 + 10 x index). Registered after the lock
# here, not in pilots.csv (a locked file), so the 118-row formal argv set and
# pilots.csv stay unchanged.
TOPOLOGY_PILOT_CLASS = "cp1-topology"
TOPOLOGY_PILOTS = [
    {"pilot_index": 63 + i, "pilot_class": TOPOLOGY_PILOT_CLASS, "condition_id": cid, "repetition": rep,
     "seed": C.pilot_seed(63 + i), "het_rate": "", "fixture": "64mib-v2",
     "run_id": C.pilot_run_id(TOPOLOGY_PILOT_CLASS, cid, rep)}
    for i, (cid, rep) in enumerate([("T01", 1), ("T01", 2), ("T01", 3), ("T02", 1), ("T02", 2), ("T02", 3)])]
assert [p["seed"] for p in TOPOLOGY_PILOTS] == [26100630, 26100640, 26100650, 26100660, 26100670, 26100680]
assert max(p["pilot_index"] for p in C.pilot_list()) == 62


def is_topology(kind):
    return kind in KINDS


def pilot_row(repetition, index):
    entry = next((p for p in TOPOLOGY_PILOTS if p["pilot_index"] == index), None)
    need(entry is not None, "unregistered topology pilot index")
    need(entry["repetition"] == repetition, "topology pilot repetition mismatch")
    c = C.condition(entry["condition_id"])
    return {"run_id": entry["run_id"], "phase": "pilot", "condition_id": c["condition_id"],
            "scenario": c["scenario"], "mode": c["mode"], "variant": c["variant"], "repetition": repetition,
            "seed": entry["seed"], "flag_set": c["flag_set"], "lease_seconds": c["lease_seconds"],
            "file_mib": c["file_mib"], "chunk_kib": c["chunk_kib"], "agents": c["agents"],
            "fixture": C.fixture_of(c), "stale_fixture": C.stale_fixture_of(c), "budget_class": c["budget_class"],
            "scheduler_config": c["scheduler_config"], "scheduler_config_sha256": C.CONFIG_SHA.get(c["scheduler_config"], "")}


def allowed(row, kind):
    need(kind in KINDS, "not a topology kind")
    need(row["condition_id"] in CONDITIONS and row["budget_class"] == BUDGET_CLASS,
         "only T01 and T02 run as the topology supplement")
    need(row["phase"] == ("pilot" if kind == PILOT_KIND else "6-cp1-topology"), "topology kind/phase mismatch")
    need(row["mode"] == "dual-trust-adaptive" and int(row["agents"]) == 4 and int(row["file_mib"]) == 64,
         "topology row is not adaptive with four agents and 64 MiB")
    need(row["scenario"] == (C.NORM if row["condition_id"] == "T01" else C.PM), "topology scenario mismatch")


def check_parameters(data):
    need(data.get("schema") == PARAMETERS_SCHEMA, "topology parameters schema mismatch")
    need(data.get("status") in ("TBD", "locked"), "topology parameters status must be TBD or locked")
    need(set(data.get("budgets_seconds") or {}) == {BUDGET_CLASS}
         and set(data.get("budget_proposal_sha256") or {}) == {BUDGET_CLASS}, "topology parameters budget class mismatch")
    if data["status"] == "locked":
        positive(data["budgets_seconds"][BUDGET_CLASS], "topology budget", integer=True)
        value = data["budget_proposal_sha256"][BUDGET_CLASS]
        need(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None, "topology budget proposal SHA-256 missing")
    return data


def load_parameters(directory):
    return check_parameters(json.loads((Path(directory) / PARAMETERS).read_text(encoding="utf-8")))


def budget_seconds(params, profile, kind):
    if kind == PILOT_KIND:
        value = (profile.get("s2_supplement_pilot_budgets_seconds") or {}).get(TOPOLOGY_PILOT_CLASS)
        positive(value, "topology pilot budget (s2_supplement_pilot_budgets_seconds.cp1-topology)", integer=True)
        return value
    need(params.get("status") == "locked", "topology parameters are not locked: topology plan rows cannot run")
    value = params["budgets_seconds"][BUDGET_CLASS]
    positive(value, "topology budget", integer=True)
    return value


# ---------------------------------------------------------------- DC topology configuration

def _ipv4(value):
    return isinstance(value, str) and re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", value) is not None \
        and all(0 <= int(x) <= 255 for x in value.split("."))


def _sha(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def check_config(cfg):
    """topology.json: written once by the operator (RUNBOOK T2), pinned by
    SHA-256 in every topology batch receipt."""
    need(isinstance(cfg, dict) and cfg.get("schema") == CONFIG_SCHEMA, "topology config schema mismatch")
    need(set(cfg) == {"schema", "cp2_address", "ssh_port", "wan_interface", "cp2_controller_sha256", "cp2_config_sha256",
                      "ca_cert_sha256", "agent_cert_sha256", "server_cert_sha256", "coordinator_cert_sha256",
                      "ufw_baseline_sha256"}, "topology config keys mismatch")
    need(_ipv4(cfg["cp2_address"]) and cfg["cp2_address"] != DC, "topology config: cp2_address must be an IPv4 address other than DC")
    need(type(cfg["ssh_port"]) is int and 1 <= cfg["ssh_port"] <= 65535, "topology config: ssh_port")
    need(isinstance(cfg["wan_interface"], str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", cfg["wan_interface"]) is not None,
         "topology config: wan_interface")
    for key in ("cp2_controller_sha256", "cp2_config_sha256", "ca_cert_sha256", "agent_cert_sha256",
                "server_cert_sha256", "coordinator_cert_sha256", "ufw_baseline_sha256"):
        need(_sha(cfg[key]), "topology config: " + key)
    return cfg


def load_config(path=CONFIG_PATH):
    return check_config(json.loads(Path(path).read_text(encoding="utf-8")))


def pki_files():
    return {"ca": PKI_DIR / "ca.crt", "server_cert": PKI_DIR / "server.crt", "server_key": PKI_DIR / "server.key",
            "coordinator_cert": PKI_DIR / "coordinator.crt", "coordinator_key": PKI_DIR / "coordinator.key"}


def check_pki(cfg, sha):
    f = pki_files()
    need(sha(f["ca"]) == cfg["ca_cert_sha256"] and sha(f["server_cert"]) == cfg["server_cert_sha256"]
         and sha(f["coordinator_cert"]) == cfg["coordinator_cert_sha256"], "DC PKI certificate SHA-256 differs from topology.json")
    return f


# ---------------------------------------------------------------- NATS configuration and validity

AGENT_PUBLISH = ["transfer.task", "transfer.result", "transfer.dlq", "transfer.agent.heartbeat", "transfer.control.done",
                 "$JS.API.>", "$JS.ACK.SECURE_TRANSFER.>"]
AGENT_SUBSCRIBE = ["_INBOX.>", "transfer.task", "transfer.task.*"]


def _quote(value):
    need(isinstance(value, str) and '"' not in value and "\\" not in value and "\n" not in value, "unsafe NATS config value")
    return '"' + value + '"'


def nats_config(store_dir, pki):
    """Per-run nats-server configuration (0600 in the run directory). Listens
    on <DC>:4222 only; TLS 1.2+ with client certificates required and mapped
    to users by subject; no user/password/token. The coordinator user may use
    every subject (it is the trusted controller, as on 127.0.0.1 in the formal
    runs); the shared agent user is limited to the subjects the frozen Agent
    uses (48e12c3: internal/protocol, internal/taskack, cmd/agent)."""
    lst = lambda xs: "[" + ", ".join(_quote(x) for x in xs) + "]"
    return "\n".join([
        "# S2 topology run (lock record 13.21-T); generated by topology_support.nats_config",
        "listen: " + _quote(DC + ":4222"),
        "jetstream { store_dir: " + _quote(str(store_dir)) + " }",
        "tls {",
        "  cert_file: " + _quote(str(pki["server_cert"])),
        "  key_file: " + _quote(str(pki["server_key"])),
        "  ca_file: " + _quote(str(pki["ca"])),
        "  verify_and_map: true",
        "  timeout: 5",
        "}",
        "authorization {",
        "  users = [",
        "    {user: " + _quote(COORDINATOR_SUBJECT) + ", permissions: {publish: " + lst([">"]) + ", subscribe: " + lst([">"]) + "}}",
        "    {user: " + _quote(AGENT_SUBJECT) + ", permissions: {publish: " + lst(AGENT_PUBLISH) + ", subscribe: " + lst(AGENT_SUBSCRIBE) + "}}",
        "  ]",
        "}",
        ""])


# nats-server 2.14.2 logs a denied publish/subscribe as "Publish Violation" /
# "Subscription Violation" (client.go pubPermissionViolation and
# subPermissionViolation) and sends "Permissions Violation" to the client.
# The criterion "Permissions Violation = 0 in nats.log" counts all three.
VIOLATION = re.compile(r"Permissions Violation|Publish Violation|Subscription Violation")


def count_violations(text):
    return len(VIOLATION.findall(text))


# ---------------------------------------------------------------- route criterion

def route_facts(raw, cp2):
    """`ip -4 route get <CP2222>` (text form) -> normalised facts. The
    criterion: mtu lock 1400, no via, the route to CP2222 itself."""
    text = " ".join(raw.split())
    text = re.sub(r"\bexpires \S+", "", text)
    text = " ".join(text.split())
    fields = text.split()
    dev = fields[fields.index("dev") + 1] if "dev" in fields and fields.index("dev") + 1 < len(fields) else None
    return {"normalised": text, "starts_with_cp2": bool(fields) and fields[0] == cp2, "via": " via " in " " + text + " ",
            "mtu_lock_1400": re.search(r"\bmtu lock 1400\b", text) is not None, "dev": dev}


def route_ok(facts):
    return facts["starts_with_cp2"] and not facts["via"] and facts["mtu_lock_1400"] and facts["dev"] is not None


# ---------------------------------------------------------------- listener check

def listener_ready_topology(out, port, pid):
    """Recorded `ss -H -lntp '( sport = :PORT )'` output -> True (ready),
    False (not listening yet, or listed without users:(...) as in the formal
    port_ready race), or EvidenceError (foreign, extra or non-DC listener)."""
    need(port in PORTS, "port outside the topology listeners")
    lines = [l for l in out.splitlines() if l.strip()]
    if not lines:
        return False
    fields = lines[0].split()
    if len(lines) == 1 and len(fields) >= 4 and fields[3] == DC + ":" + str(port) and "users:(" not in lines[0]:
        return False
    need(len(lines) == 1, "more than one listener on port " + str(port))
    need(len(fields) >= 4 and fields[3] == DC + ":" + str(port), "listener not bound to the DC address on port " + str(port))
    need(re.search(r"\bpid=" + str(pid) + r",", lines[0]) is not None, "listener PID differs from the registered unit")
    return True


# ---------------------------------------------------------------- Coordinator and probe

def coordinator_args(base, pki):
    """dc_single.Executor.coordinator_args(run) with the topology endpoints:
    -sender http://<DC>:9000, -receiver http://<DC>:9001, -nats tls://<DC>:4222,
    plus the coordinator's client certificate. Every other argument is kept."""
    args = list(base)
    for flag, value in (("-sender", "http://" + DC + ":9000"), ("-receiver", "http://" + DC + ":9001"),
                        ("-nats", "tls://" + DC + ":4222")):
        need(args.count(flag) == 1, "coordinator argument missing: " + flag)
        args[args.index(flag) + 1] = value
    return args + ["-nats-ca", str(pki["ca"]), "-nats-cert", str(pki["coordinator_cert"]),
                   "-nats-key", str(pki["coordinator_key"])]


def probe_sender(root, fixture, deadline, http_get, write_json):
    """dc_support.probe_sg for the Sender on DC (<DC>:9000)."""
    need(http_get(DC, 9000, "/health", 3, deadline) == b"ok\n", "DC Sender health mismatch")
    samples = []
    for sample in fixture["samples"]:
        data = http_get(DC, 9000, "/chunk?offset=" + str(sample["offset"]) + "&size=" + str(sample["size"]),
                        sample["size"], deadline)
        digest = hashlib.sha256(data).hexdigest()
        need(digest == sample["sha256"], "DC Sender fixture sample SHA mismatch")
        samples.append({"offset": sample["offset"], "size": sample["size"], "sha256": digest})
    write_json(root / ("sender-probe-" + uuid.uuid4().hex + ".json"),
               {"utc": utc(), "endpoint": DC + ":9000", "health": "ok", "samples": samples,
                "full_source_sha256_from_receipt": fixture["source_sha256"]})


# ---------------------------------------------------------------- precreate over TLS

def tls_context(pki):
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(pki["ca"]))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(pki["coordinator_cert"]), str(pki["coordinator_key"]))
    return ctx


def js_api_tls(subject, data, deadline, context, host=None, port=4222, connect=socket.create_connection):
    """dc_support.js_api over TLS. Differences: the server is <DC>:4222, its
    INFO must announce tls_required, and the socket is wrapped (CA-verified
    server certificate for the DC IP, coordinator client certificate) before
    the first byte is written. The bytes written after the handshake are the
    frozen function's, unchanged."""
    host = host or DC
    inbox = "_INBOX.fl2." + uuid.uuid4().hex
    need(subject.startswith("$JS.API.STREAM."), "API subject outside stream control")
    raw = connect((host, port), timeout=max(0.001, deadline - time.monotonic()))
    try:
        plain = raw.makefile("rb")
        info_line = plain.readline()
        need(info_line.startswith(b"INFO "), "not a NATS server")
        server_info = json.loads(info_line[5:])
        need(isinstance(server_info, dict) and server_info.get("version") == "2.14.2"
             and server_info.get("jetstream") is True, "Exact NATS version/JetStream INFO gate failed")
        need(server_info.get("tls_required") is True, "topology NATS must require TLS")
        s = context.wrap_socket(raw, server_hostname=host)
        raw = s
        reader = s.makefile("rb")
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
                raise EvidenceError("NATS protocol error: " + line[:200].decode("utf-8", "replace").strip())
            elif line.startswith(b"MSG "):
                fields = line.split()
                need(fields[1].decode() == inbox and fields[2] == b"1", "foreign API reply")
                size = int(fields[-1])
                need(0 < size <= 1048576, "API reply size invalid")
                payload = reader.read(size + 2)
                need(len(payload) == size + 2 and payload[-2:] == b"\r\n", "partial JS API payload")
                reply = json.loads(payload[:-2])
                need("error" not in reply, "JS API error: " + str(reply.get("error")))
                return reply
    finally:
        raw.close()


def precreate_tls(root, deadline, pki, dc_support, write_json, host=None, port=4222, connect=socket.create_connection):
    """dc_support.precreate with js_api_tls: the same hash-verified frozen
    CREATE wire, the same effective-config checks, the same evidence record."""
    wire_path = Path(dc_support.__file__).parent / "jetstream-create-wire.json"
    payload = wire_path.read_bytes()
    need(hashlib.sha256(payload).hexdigest() == dc_support.CREATE_WIRE_SHA, "frozen CREATE wire SHA mismatch")
    wire = json.loads(payload)
    need(isinstance(wire, dict), "frozen CREATE wire is not an object")
    effective = dict(wire, max_consumers=-1, max_msgs=-1, max_bytes=-1, max_msgs_per_subject=-1, num_replicas=1, max_msg_size=-1)
    context = tls_context(pki) if not isinstance(pki, ssl.SSLContext) else pki
    created = js_api_tls("$JS.API.STREAM.CREATE.SECURE_TRANSFER", payload, deadline, context, host, port, connect)
    dc_support.validate_effective_stream(created["config"], effective)
    info = js_api_tls("$JS.API.STREAM.INFO.SECURE_TRANSFER", {}, deadline, context, host, port, connect)
    dc_support.validate_effective_stream(info["config"], effective)
    write_json(root / "precreate.json", {"utc": utc(), "create": created, "info": info, "config": wire,
                                         "create_wire_sha256": dc_support.CREATE_WIRE_SHA, "api_client_closed": True,
                                         "transport": "tls", "client_subject": COORDINATOR_SUBJECT})


# ---------------------------------------------------------------- control channel (forced-command SSH)

def ssh_argv(cfg):
    """No remote command: the CP2222 key forces cp2_agents.py. Host key pinned
    in a dedicated known_hosts (fingerprint checked on CP2222 at setup)."""
    return ["ssh", "-i", str(SSH_KEY), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + str(KNOWN_HOSTS),
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=5",
            "-o", "ServerAliveCountMax=2", "-o", "LogLevel=ERROR", "-T", "-p", str(cfg["ssh_port"]),
            "root@" + cfg["cp2_address"]]


def control(cfg, request, timeout, log_path=None, runner=subprocess.run, cp2=None):
    """One request to cp2_agents.py. The request is validated locally with the
    CP2222 whitelist (cp2_agents.parse_request) before it is sent; the reply
    must be one JSON object with ok true. Requests and the SHA-256 of every
    reply are appended to log_path (replies of collect are large)."""
    if cp2 is None:
        import cp2_agents as cp2
    data = json.dumps(request, sort_keys=True).encode()
    cp2.parse_request(data)
    started = utc()
    try:
        p = runner(ssh_argv(cfg), input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise EvidenceError("control channel timeout: " + request["action"])
    out, err = p.stdout, p.stderr.decode("utf-8", "replace")
    if log_path is not None:
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"utc": started, "request": request, "exit": p.returncode,
                                "reply_sha256": hashlib.sha256(out).hexdigest(), "reply_bytes": len(out),
                                "stderr": err[-500:]}, sort_keys=True) + "\n")
    try:
        reply = json.loads(out.decode("utf-8"))
    except ValueError:
        raise EvidenceError("control channel reply is not JSON (exit " + str(p.returncode) + "): " + err[-300:])
    need(isinstance(reply, dict) and reply.get("ok") is True and p.returncode == 0,
         "CP2222 refused " + request["action"] + ": " + str(reply.get("error") if isinstance(reply, dict) else reply))
    return reply["result"]


def control_timeout(action, profile):
    """SSH timeout per action: start launches five units (startup budget),
    stop may wait the teardown time for each Agent and the guard."""
    t = profile["timeouts"]
    return {"probe": 4 * t["command_seconds"], "status": 2 * t["command_seconds"],
            "collect": 4 * t["command_seconds"], "start": t["startup_total_seconds"],
            "stop": 6 * t["teardown_seconds"] + 30}[action]


def check_batch_start(receipt, profile_sha, config_sha):
    """dc_single launcher, topology kinds: --sg-start is the topology batch
    receipt (topology_batch.py), not an SG receipt."""
    need(isinstance(receipt, dict) and receipt.get("schema") == "topology-batch-start-v1",
         "topology kinds need a topology batch receipt (topology-batch-start-v1)")
    need(isinstance(receipt.get("batch_id"), str) and BATCH_ID.fullmatch(receipt["batch_id"]) is not None,
         "unsafe topology batch ID")
    need(receipt.get("profile_sha256") == profile_sha, "topology batch receipt pins another profile")
    need(receipt.get("topology_config_sha256") == config_sha, "topology batch receipt pins another topology.json")
    need(_sha(receipt.get("cp2_probe_sha256")) and isinstance(receipt.get("deadline_utc"), str)
         and isinstance(receipt.get("clock"), dict), "topology batch receipt incomplete")
    return receipt


def check_agent_tails(specs, remote_argvs):
    """The CP2222 template's Agent-specific flags (after -nats-key) equal
    s2_support.agents' extra flags for this row, the fault log path moved to
    the CP2222 run directory."""
    need(len(specs) == len(remote_argvs) == 4, "four Agents expected")
    for (agent_id, _, extra), argv in zip(specs, remote_argvs):
        need(argv.count("-nats-key") == 1 and argv[argv.index("-id") + 1] == agent_id, "remote argv identity")
        tail = argv[argv.index("-nats-key") + 2:]
        want = list(extra)
        if "-fault-log" in want:
            i = want.index("-fault-log")
            need(len(tail) == len(want) and tail[:i + 1] == want[:i + 1]
                 and tail[i + 1].endswith("/fault-" + agent_id + ".jsonl"), "remote fault flags differ for " + agent_id)
        else:
            need(tail == want, "remote Agent flags differ for " + agent_id)


def run_ident(req):
    return {"planned_run_id": req["planned_run_id"], "attempt": req["attempt"], "tag": req["tag"]}


def start_request(req):
    return dict(run_ident(req), action="start", runtime_max_seconds=int(req["total_bound_seconds"]),
                agents=[{"agent_id": a, "ground_truth": t, "seed_offset": i + 1}
                        for i, (a, t, _) in enumerate(req["s2"]["agents"])])


def expected_remote_argv(cp2, cp2_config, req):
    """The argv cp2_agents.py must report for each Agent: its own template
    (cp2_agents.agent_argv) with the run's seed and the CP2222 run directory."""
    # PurePosixPath: the CP2222 paths are Linux paths whatever host builds them.
    root = PurePosixPath(CP2_BASE) / "runs" / (req["planned_run_id"] + ("-retry" + str(req["attempt"]) if req["attempt"] else ""))
    saved = cp2.BASE, cp2.PKI
    cp2.BASE, cp2.PKI = PurePosixPath(CP2_BASE), PurePosixPath(CP2_BASE) / "pki"
    try:
        return [cp2.agent_argv(cp2_config, root, req["row"]["seed"], i, a, t)
                for i, (a, t, _) in enumerate(req["s2"]["agents"])]
    finally:
        cp2.BASE, cp2.PKI = saved


def check_probe(probe, cfg, profile, controller_sha, max_memory_fraction=0.75):
    """CP2222 installation and host criteria (batch start and every run start)."""
    problems = []
    if probe["controller_sha256"] != controller_sha or probe["controller_sha256"] != cfg["cp2_controller_sha256"]:
        problems.append("cp2_agents.py on CP2222 differs from the DC delivery copy / topology.json")
    if probe["config_sha256"] != cfg["cp2_config_sha256"]:
        problems.append("cp2.json SHA-256 differs from topology.json")
    c = probe["config"]
    if c["dc_address"] != DC:
        problems.append("cp2.json dc_address is not the DC address")
    if c["agent_sha256"] != profile["s2_sut"]["binaries"]["agent"] or not probe["agent_binary_ok"]:
        problems.append("CP2222 agent binary differs from the profile's S2 agent")
    if c["resources"] != {k: profile["resources"]["dc_agent"][k] for k in c["resources"]}:
        problems.append("cp2.json resources differ from the profile's dc_agent")
    if probe["pki_sha256"].get("ca") != cfg["ca_cert_sha256"] or probe["pki_sha256"].get("cert") != cfg["agent_cert_sha256"]:
        problems.append("CP2222 CA or agent certificate differs from topology.json")
    show = dict(line.split("=", 1) for line in probe["timedatectl_show"].splitlines() if "=" in line)
    if show.get("NTPSynchronized") != "yes":
        problems.append("CP2222 clock not synchronised (NTPSynchronized != yes)")
    routes = probe["route_to_dc"]
    if not (isinstance(routes, list) and len(routes) == 1 and "gateway" not in routes[0]):
        problems.append("CP2222 route to DC is not a single direct route")
    if probe["fl2cp_units"].strip():
        problems.append("CP2222 has fl2cp units before this start")
    available = probe["meminfo"].get("MemAvailable_kib", 0) * 1024
    need_bytes = 4 * profile["resources"]["dc_agent"]["memory_max_bytes"]
    if need_bytes > max_memory_fraction * available:
        problems.append("memory criterion: 4 x dc_agent.memory_max_bytes = %d > 75%% of CP2222 MemAvailable (%d)"
                        % (need_bytes, available))
    return {"ok": not problems, "problems": problems, "memory_criterion_bytes": need_bytes,
            "mem_available_bytes": available, "clock": show.get("NTPSynchronized")}


def extract_collect(result, dest, write_json):
    """Verify the collect tar's SHA-256, extract regular files only into
    dest (new directory) and check every member's SHA-256."""
    blob = base64.b64decode(result["tar_gz_b64"], validate=True)
    need(hashlib.sha256(blob).hexdigest() == result["tar_gz_sha256"], "collect tar SHA-256 mismatch")
    dest.mkdir(mode=0o700)
    (dest / "collect.tar.gz").write_bytes(blob)
    seen = {}
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
        for member in tar.getmembers():
            name = member.name
            need(member.isreg() and not name.startswith("/") and ".." not in name.split("/") and "\\" not in name,
                 "unsafe collect member: " + name)
            data = tar.extractfile(member).read()
            need(hashlib.sha256(data).hexdigest() == result["files"].get(name), "collect member SHA-256 mismatch: " + name)
            target = dest / "files" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            seen[name] = hashlib.sha256(data).hexdigest()
    need(seen == result["files"], "collect member list mismatch")
    write_json(dest / "collect.json", {"utc": utc(), "tar_gz_sha256": result["tar_gz_sha256"], "files": seen})
    return seen


# ---------------------------------------------------------------- per-run validity (written by dc_single, read by reconcile)

VALIDITY_SCHEMA = "s2-topology-validity-v1"


def validity_record(route_before, route_after, nats_log_text, probe_verdict, collect_files):
    """The topology validity criteria of one run (review 2026-11-10). Any
    failed criterion makes the run INCOMPLETE (harness); memory peaks are
    evidence only and not part of it."""
    criteria = {
        "route_before_ok": bool(route_before) and route_ok(route_before),
        "route_after_ok": bool(route_after) and route_ok(route_after),
        "route_unchanged": bool(route_before) and bool(route_after)
                           and route_before["normalised"] == route_after["normalised"],
        "nats_permission_violations_zero": count_violations(nats_log_text) == 0,
        "cp2_probe_ok": bool(probe_verdict) and probe_verdict.get("ok") is True,
        "cp2_evidence_collected": bool(collect_files) and "memory-peak.json" in collect_files
                                  and "stopped.json" in collect_files,
    }
    return {"schema": VALIDITY_SCHEMA, "utc": utc(), "criteria": criteria, "effective": all(criteria.values()),
            "nats_permission_violations": count_violations(nats_log_text),
            "route_before": route_before and route_before["normalised"],
            "route_after": route_after and route_after["normalised"],
            "cp2_clock_synchronised": bool(probe_verdict) and probe_verdict.get("clock") == "yes"}
