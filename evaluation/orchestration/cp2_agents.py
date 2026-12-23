"""S2 supplement, CP1 topology (T01, T02; lock record 13.21-T): the CP2222
side. Standard library only (Python 3.12, systemd 255). Installed on CP2222
as /root/capstone-s2-cp2/ctl/cp2_agents.py and reached ONLY through the DC's
forced-command SSH key:

  authorized_keys: from="<DC>",restrict,command="/usr/bin/python3 -I -B
                   /root/capstone-s2-cp2/ctl/cp2_agents.py" ssh-ed25519 ... s2-topology-<date>

One request per connection: a single JSON object on stdin (at most 64 KiB),
one JSON object on stdout. SSH_ORIGINAL_COMMAND must be empty and there are
no command-line arguments (the only argv form is the guard mode below, which
systemd starts, never SSH).

Strict whitelist (anything else is refused before any action):
  {"action": "probe"}                                    read-only host state
  {"action": "start", "planned_run_id", "attempt", "tag",
   "runtime_max_seconds", "agents": [4 x {"agent_id", "ground_truth", "seed_offset"}]}
  {"action": "status"|"stop"|"collect", "planned_run_id", "attempt", "tag"}

  * duplicate keys, unknown or missing keys, wrong types: refused;
  * planned_run_id: one of the 16 built-in run IDs (plan rows 416-425 and the
    topology pilots 63-68); the seed and the condition come from the built-in
    table, never from the request;
  * attempt 0..9 (run directory <planned_run_id>[-retry<attempt>]); tag
    fl2dc + 32 lowercase hex (the DC run's tag; units fl2cp<hex>-...);
  * agents: exactly the four agents of the condition, in the launch order of
    s2_support.agents (T01 four honest; T02 evil-agent first), seed_offset
    1..4 in order; attack flags are fixed here (evil-agent: -tamper-rate 1.0
    and -fault-log in the run directory), never taken from the request;
  * no paths, URLs or free strings: the NATS address, the CA, the shared
    agent certificate and its key come from the installed configuration
    /root/capstone-s2-cp2/etc/cp2.json and /root/capstone-s2-cp2/pki/.

Each Agent runs in a systemd transient unit with the properties of
dc_single.Executor.launch (resource limits = the profile's dc_agent, copied
into cp2.json at install and compared by the DC at every run), inside a new
slice, bound to a per-run guard unit (cp2_agents.py --guard) that samples the
host and the Agent cgroups and bounds the run (RuntimeMaxSec). stop reads
every Agent's cgroup memory.peak before the unit stops (evidence only, lock
record 13.21-T), then stops only the units this run registered. collect
returns the run directory as a gzip tar (base64) with its SHA-256.
"""
import base64
import datetime
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import time
from pathlib import Path

BASE = Path("/root/capstone-s2-cp2")
CONFIG = BASE / "etc" / "cp2.json"
RUNS = BASE / "runs"
PKI = BASE / "pki"
SELF = BASE / "ctl" / "cp2_agents.py"
PYTHON = "/usr/bin/python3"
MAX_REQUEST = 65536
MAX_COLLECT_BYTES = 64 << 20
CONFIG_SCHEMA = "cp2-agents-config-v1"
CGROUP_ROOT = Path("/sys/fs/cgroup")
NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)  # Linux; the workstation tests run elsewhere

# planned_run_id -> (condition, seed). Plan rows 416-425 (plan.csv lines
# 417-426) and the topology pilots 63-68 (registered after the lock, 13.21-T,
# topology_support.TOPOLOGY_PILOTS). The DC tests compare this table with plan.csv
# and topology_support.TOPOLOGY_PILOTS.
RUN_TABLE = {
    "S2-T01-normal-dual-trust-adaptive-cp1-topology-r1": ("T01", 26111000),
    "S2-T01-normal-dual-trust-adaptive-cp1-topology-r2": ("T01", 26112000),
    "S2-T01-normal-dual-trust-adaptive-cp1-topology-r3": ("T01", 26113000),
    "S2-T01-normal-dual-trust-adaptive-cp1-topology-r4": ("T01", 26114000),
    "S2-T01-normal-dual-trust-adaptive-cp1-topology-r5": ("T01", 26115000),
    "S2-T02-persistent-malicious-dual-trust-adaptive-cp1-topology-r1": ("T02", 26111000),
    "S2-T02-persistent-malicious-dual-trust-adaptive-cp1-topology-r2": ("T02", 26112000),
    "S2-T02-persistent-malicious-dual-trust-adaptive-cp1-topology-r3": ("T02", 26113000),
    "S2-T02-persistent-malicious-dual-trust-adaptive-cp1-topology-r4": ("T02", 26114000),
    "S2-T02-persistent-malicious-dual-trust-adaptive-cp1-topology-r5": ("T02", 26115000),
    "S2-PILOT-cp1-topology-T01-r1": ("T01", 26100630),
    "S2-PILOT-cp1-topology-T01-r2": ("T01", 26100640),
    "S2-PILOT-cp1-topology-T01-r3": ("T01", 26100650),
    "S2-PILOT-cp1-topology-T02-r1": ("T02", 26100660),
    "S2-PILOT-cp1-topology-T02-r2": ("T02", 26100670),
    "S2-PILOT-cp1-topology-T02-r3": ("T02", 26100680),
}
# s2_support.agents order: NORM (T01) and PM with four agents (T02).
CONDITION_AGENTS = {
    "T01": (("normal-agent", "honest"), ("healthy-extra-1", "honest"),
            ("healthy-extra-2", "honest"), ("healthy-extra-3", "honest")),
    "T02": (("evil-agent", "persistently_malicious"), ("normal-agent", "honest"),
            ("healthy-extra-2", "honest"), ("healthy-extra-3", "honest")),
}
AGENT_IDS = {"normal-agent", "healthy-extra-1", "healthy-extra-2", "healthy-extra-3", "evil-agent"}
TRUTHS = {"honest", "persistently_malicious"}
RUN_KEYS = {"action", "planned_run_id", "attempt", "tag"}
REQUEST_KEYS = {"probe": {"action"}, "start": RUN_KEYS | {"runtime_max_seconds", "agents"},
                "status": RUN_KEYS, "stop": RUN_KEYS, "collect": RUN_KEYS}
SPEC_KEYS = {"agent_id", "ground_truth", "seed_offset"}
TAG = re.compile(r"fl2dc[0-9a-f]{32}")
RESOURCE_KEYS = ("cpu_percent", "cpu_weight", "memory_high_bytes", "memory_max_bytes", "tasks_max")
UNIT_KEYS = ("Id", "LoadState", "ActiveState", "SubState", "Description", "InvocationID", "MainPID",
             "ExecMainPID", "ExecMainStartTimestampMonotonic", "ControlGroup", "ExecMainCode",
             "ExecMainStatus", "Result")
# A slice has no Exec*/MainPID/Result properties: systemd 255 (CP2222) and 257
# (DC) omit them from `systemctl show` (pilot 63 finding, 2026-11-11). Slices
# are queried with these keys only, as dc_single.slice_show does on DC.
SLICE_KEYS = ("Id", "LoadState", "ActiveState", "Description", "ControlGroup", "FragmentPath", "Transient", "SubState")


class Refused(Exception):
    pass


def need(ok, message):
    if not ok:
        raise Refused(message)


def utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sha_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


# ---------------------------------------------------------------- request parsing

def _no_duplicates(pairs):
    keys = [k for k, _ in pairs]
    need(len(keys) == len(set(keys)), "duplicate JSON key")
    return dict(pairs)


def _int(value, lo, hi, name):
    need(type(value) is int and lo <= value <= hi, name + " must be an integer in " + str(lo) + ".." + str(hi))
    return value


def parse_request(raw):
    """bytes -> validated request dict, or Refused. No action is taken here."""
    need(isinstance(raw, bytes) and 0 < len(raw) <= MAX_REQUEST, "request must be 1..65536 bytes")
    try:
        text = raw.decode("utf-8", "strict")
        req = json.loads(text, object_pairs_hook=_no_duplicates,
                         parse_constant=lambda c: (_ for _ in ()).throw(Refused("non-finite JSON number")))
    except Refused:
        raise
    except (UnicodeDecodeError, ValueError) as e:
        raise Refused("request is not strict UTF-8 JSON: " + type(e).__name__)
    need(isinstance(req, dict), "request must be a JSON object")
    action = req.get("action")
    need(isinstance(action, str) and action in REQUEST_KEYS, "unknown action")
    need(set(req) == REQUEST_KEYS[action], "request keys for " + action + " must be exactly " + ",".join(sorted(REQUEST_KEYS[action])))
    if action == "probe":
        return req
    need(isinstance(req["planned_run_id"], str) and req["planned_run_id"] in RUN_TABLE, "planned_run_id not in the built-in table")
    _int(req["attempt"], 0, 9, "attempt")
    need(isinstance(req["tag"], str) and TAG.fullmatch(req["tag"]) is not None, "tag must be fl2dc + 32 lowercase hex")
    if action == "start":
        _int(req["runtime_max_seconds"], 60, 14400, "runtime_max_seconds")
        agents = req["agents"]
        need(isinstance(agents, list) and len(agents) == 4, "exactly four agents")
        condition = RUN_TABLE[req["planned_run_id"]][0]
        for position, spec in enumerate(agents):
            need(isinstance(spec, dict) and set(spec) == SPEC_KEYS, "agent spec keys must be exactly agent_id,ground_truth,seed_offset")
            need(isinstance(spec["agent_id"], str) and spec["agent_id"] in AGENT_IDS, "unknown agent_id")
            need(isinstance(spec["ground_truth"], str) and spec["ground_truth"] in TRUTHS, "unknown ground_truth")
            need(spec["ground_truth"] == ("persistently_malicious" if spec["agent_id"] == "evil-agent" else "honest"),
                 "ground_truth does not match agent_id")
            _int(spec["seed_offset"], 1, 4, "seed_offset")
            need(spec["seed_offset"] == position + 1, "seed_offset must be the launch position + 1")
        need(len({s["agent_id"] for s in agents}) == 4, "agent_id values must differ")
        need(tuple((s["agent_id"], s["ground_truth"]) for s in agents) == CONDITION_AGENTS[condition],
             "agents differ from the " + condition + " definition (s2_support.agents order)")
    return req


def run_name(req):
    return req["planned_run_id"] + ("-retry" + str(req["attempt"]) if req["attempt"] else "")


def unit_prefix(tag):
    return "fl2cp" + tag[len("fl2dc"):]


# ---------------------------------------------------------------- installed configuration

def _positive_int(value, name):
    need(type(value) is int and value > 0, "config: " + name + " must be a positive integer")
    return value


def check_config(cfg):
    need(isinstance(cfg, dict) and cfg.get("schema") == CONFIG_SCHEMA, "config schema mismatch")
    need(set(cfg) == {"schema", "dc_address", "nats_port", "agent_binary", "agent_sha256", "resources",
                      "guard", "timeouts"}, "config keys mismatch")
    address = cfg["dc_address"]
    need(isinstance(address, str) and re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", address) is not None
         and all(0 <= int(x) <= 255 for x in address.split(".")), "config: dc_address must be an IPv4 address")
    need(cfg["nats_port"] == 4222, "config: nats_port must be 4222")
    binary = BASE.as_posix() + "/bin/agent"
    need(cfg["agent_binary"] == binary, "config: agent_binary must be " + binary)
    need(isinstance(cfg["agent_sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", cfg["agent_sha256"]) is not None,
         "config: agent_sha256")
    r = cfg["resources"]
    need(isinstance(r, dict) and set(r) == set(RESOURCE_KEYS), "config: resources keys")
    for key in RESOURCE_KEYS:
        _positive_int(r[key], "resources." + key)
    need(r["memory_high_bytes"] <= r["memory_max_bytes"] and r["cpu_weight"] <= 10000, "config: resource relation")
    g = cfg["guard"]
    need(isinstance(g, dict) and set(g) == {"poll_seconds", "max_sample_gap_seconds"}, "config: guard keys")
    need(type(g["poll_seconds"]) in (int, float) and 0 < g["poll_seconds"] <= 60, "config: guard.poll_seconds")
    need(type(g["max_sample_gap_seconds"]) in (int, float) and g["max_sample_gap_seconds"] >= g["poll_seconds"],
         "config: guard.max_sample_gap_seconds")
    t = cfg["timeouts"]
    need(isinstance(t, dict) and set(t) == {"command_seconds", "teardown_seconds"}, "config: timeouts keys")
    _positive_int(t["command_seconds"], "timeouts.command_seconds")
    _positive_int(t["teardown_seconds"], "timeouts.teardown_seconds")
    return cfg


def load_config():
    raw = CONFIG.read_bytes()
    return check_config(json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates)), sha_bytes(raw)


def pki_paths():
    return {"ca": PKI / "ca.crt", "cert": PKI / "agent.crt", "key": PKI / "agent.key"}


def check_pki():
    paths = pki_paths()
    st = os.stat(PKI)
    need(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700 and st.st_uid == 0, "pki directory must be root 0700")
    for name, path in paths.items():
        s = os.lstat(path)
        need(stat.S_ISREG(s.st_mode) and s.st_uid == 0, "pki file " + name + " missing or not a root-owned regular file")
        if name == "key":
            need(stat.S_IMODE(s.st_mode) == 0o600, "agent key must be 0600")
    return {name: sha_file(path) for name, path in paths.items() if name != "key"}


# ---------------------------------------------------------------- host helpers

def run(argv, timeout, check=True):
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy") and k != "TRANSFER_SECRET"}
    p = subprocess.run([str(a) for a in argv], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       timeout=timeout, check=False, shell=False, env=env, stdin=subprocess.DEVNULL)
    out, err = p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
    need(not check or p.returncode == 0, "command failed: " + str(argv[0]) + " exit " + str(p.returncode) + ": " + err[-300:])
    return p.returncode, out, err


def unit_show(name, timeout):
    """Services only (the Agents and the guard); slices use slice_show."""
    need(re.fullmatch(r"fl2cp[0-9a-f]{32}-(?:a[0-3]|guard)\.service", name) is not None,
         "service name outside the CP2222 namespace")
    _, out, _ = run(["systemctl", "show", "--all", name] + ["--property=" + k for k in UNIT_KEYS], timeout)
    rows = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    need(set(UNIT_KEYS) <= set(rows), "systemctl property missing")
    return rows


def slice_show(name, timeout):
    """dc_single.slice_show for the CP2222 run slice."""
    need(re.fullmatch(r"fl2cp[0-9a-f]{32}\.slice", name) is not None, "slice name outside the CP2222 namespace")
    _, out, _ = run(["systemctl", "show", "--all", name] + ["--property=" + k for k in SLICE_KEYS], timeout)
    rows = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    need(set(SLICE_KEYS) <= set(rows), "slice required property missing")
    return rows


def slice_is_free(state, cgroup_exists):
    """dc_single.slice_is_free: a nonexistent slice may be synthesized as loaded/inactive."""
    return state["LoadState"] == "not-found" or (
        state["LoadState"] == "loaded" and state["ActiveState"] == "inactive"
        and state["ControlGroup"] == "" and state["FragmentPath"] == ""
        and state["Transient"] == "no" and not cgroup_exists)


def process_start(pid):
    text = Path("/proc/" + str(pid) + "/stat").read_text()
    return text[text.rfind(")") + 2:].split()[19]


def exe_of(pid):
    return os.readlink("/proc/" + str(pid) + "/exe")


def cgroup_of(pid):
    return Path("/proc/" + str(pid) + "/cgroup").read_text()


def identity(unit, description, timeout, expected_exe):
    s = unit_show(unit, timeout)
    need(s["LoadState"] == "loaded" and s["ActiveState"] == "active" and s["Description"] == description
         and s["Id"] == unit, "unit not active/owned: " + unit)
    need(re.fullmatch(r"[a-f0-9]{32}", s["InvocationID"]) is not None and s["MainPID"].isdigit()
         and int(s["MainPID"]) > 0 and s["ExecMainPID"] == s["MainPID"], "unit identity not verified: " + unit)
    pid = int(s["MainPID"])
    need("0::" + s["ControlGroup"] + "\n" in cgroup_of(pid), "PID/cgroup mismatch")
    exe = exe_of(pid)
    need(exe == expected_exe, "unit executable mismatch: " + unit)
    return {"unit": unit, "description": description, "invocation_id": s["InvocationID"], "pid": pid,
            "proc_start_ticks": process_start(pid), "exec_start_monotonic_usec": s["ExecMainStartTimestampMonotonic"],
            "cgroup": s["ControlGroup"], "exe": exe}


def same_unit(saved, s):
    return (s["Description"] == saved["description"] and s["InvocationID"] == saved["invocation_id"]
            and s["ExecMainPID"] == str(saved["pid"])
            and s["ExecMainStartTimestampMonotonic"] == saved["exec_start_monotonic_usec"]
            and s["ControlGroup"] in (saved["cgroup"], ""))


def resource_properties(r, stop_seconds):
    return ["CPUQuota=" + str(r["cpu_percent"]) + "%", "CPUWeight=" + str(r["cpu_weight"]),
            "MemoryHigh=" + str(r["memory_high_bytes"]), "MemoryMax=" + str(r["memory_max_bytes"]),
            "MemorySwapMax=0", "TasksMax=" + str(r["tasks_max"]), "CPUAccounting=yes", "MemoryAccounting=yes",
            "TasksAccounting=yes", "Restart=no", "OOMPolicy=stop", "KillMode=control-group",
            "TimeoutStopSec=" + str(stop_seconds)]


def write_json(path, data, replace=False):
    path = Path(path)
    need(replace or not path.exists(), "refusing to overwrite " + path.name)
    tmp = path.with_name("." + path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(json.dumps(data, indent=1, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def append_json(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | NOFOLLOW, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps(data, sort_keys=True) + "\n")


def private_run_dir(req, create=False):
    path = RUNS / run_name(req)
    if create:
        need(not os.path.lexists(path), "run directory already exists (attempts are never reused)")
        os.mkdir(path, 0o700)
    s = os.lstat(path)
    need(stat.S_ISDIR(s.st_mode) and stat.S_IMODE(s.st_mode) == 0o700 and s.st_uid == 0, "run directory must be root 0700")
    if not create:
        need(read_json(path / "request.json")["tag"] == req["tag"], "tag differs from the run's start request")
    return path


def cgroup_read(cgroup, name):
    need(isinstance(cgroup, str) and cgroup.startswith("/") and ".." not in cgroup.split("/"), "invalid cgroup path")
    return (CGROUP_ROOT / cgroup.lstrip("/") / name).read_text(encoding="ascii")


def counters(text):
    rows = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[1].isdigit():
            rows[fields[0]] = int(fields[1])
    return rows


def meminfo():
    rows = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, _, rest = line.partition(":")
        if key in ("MemTotal", "MemAvailable", "SwapTotal"):
            rows[key + "_kib"] = int(rest.split()[0])
    return rows


def host_psi():
    out = {}
    for kind in ("cpu", "memory", "io"):
        try:
            out[kind] = Path("/proc/pressure/" + kind).read_text()
        except OSError as e:
            out[kind] = "unreadable: " + str(e)
    return out


# ---------------------------------------------------------------- argv (dc_single agent template)

def agent_argv(cfg, root, seed, position, agent_id, truth):
    """dc_single.Executor.run's Agent argv with the topology replacements:
    the NATS URL tls://<DC>:4222 and -nats-ca/-nats-cert/-nats-key (shared
    agent certificate); the evil agent's flags are s2_support.agents' PM
    flags with the fault log in this run directory."""
    pki = pki_paths()
    argv = [cfg["agent_binary"], "-id", agent_id, "-nats", "tls://" + cfg["dc_address"] + ":" + str(cfg["nats_port"]),
            "-jetstream", "-workers", "2", "-seed", str(seed + position + 1),
            "-instance-lock-dir", str(root / "agent-locks"), "-ground-truth", truth.replace("_", "-"),
            "-nats-ca", str(pki["ca"]), "-nats-cert", str(pki["cert"]), "-nats-key", str(pki["key"])]
    if agent_id == "evil-agent":
        argv += ["-tamper-rate", "1.0", "-fault-log", str(root / "fault-evil-agent.jsonl")]
    return argv


# ---------------------------------------------------------------- actions

def probe(cfg, cfg_sha):
    timeout = cfg["timeouts"]["command_seconds"]
    result = {"config": cfg, "config_sha256": cfg_sha, "controller_sha256": sha_file(SELF),
              "agent_binary_sha256": sha_file(cfg["agent_binary"]), "pki_sha256": check_pki(),
              "meminfo": meminfo(), "utc": utc()}
    result["agent_binary_ok"] = result["agent_binary_sha256"] == cfg["agent_sha256"]
    _, result["timedatectl_show"], _ = run(["timedatectl", "show"], timeout, False)
    _, result["timesync_show"], _ = run(["timedatectl", "show-timesync", "--all"], timeout, False)
    _, route, _ = run(["ip", "-4", "-json", "route", "get", cfg["dc_address"]], timeout)
    result["route_to_dc"] = json.loads(route)
    _, link, _ = run(["ip", "-json", "link", "show"], timeout)
    result["links"] = [{"ifname": x.get("ifname"), "mtu": x.get("mtu")} for x in json.loads(link)]
    _, result["listeners"], _ = run(["ss", "-H", "-lnt"], timeout)
    _, units, _ = run(["systemctl", "list-units", "--all", "--no-legend", "--plain", "fl2cp*"], timeout)
    result["fl2cp_units"] = units
    return result


def start(cfg, cfg_sha, req):
    timeout, teardown = cfg["timeouts"]["command_seconds"], cfg["timeouts"]["teardown_seconds"]
    need(sha_file(cfg["agent_binary"]) == cfg["agent_sha256"], "agent binary SHA-256 differs from the installed configuration")
    pki = check_pki()
    condition, seed = RUN_TABLE[req["planned_run_id"]]
    prefix = unit_prefix(req["tag"])
    s = slice_show(prefix + ".slice", timeout)
    need(slice_is_free(s, (CGROUP_ROOT / (prefix + ".slice")).exists())
         and unit_show(prefix + "-guard.service", timeout)["LoadState"] == "not-found", "unit name collision")
    root = private_run_dir(req, create=True)
    write_json(root / "request.json", dict(req, received_utc=utc(), config_sha256=cfg_sha, pki_sha256=pki,
                                           condition=condition, seed=seed))
    os.mkdir(root / "agent-locks", 0o700)
    guard_unit, slice_name = prefix + "-guard.service", prefix + ".slice"
    guard_max = req["runtime_max_seconds"] + 2 * teardown + 60
    guard_desc = "FORMAL_REVIEW:" + req["tag"] + ":cp2guard"
    write_json(root / "units-intent.json", {"guard": guard_unit, "slice": slice_name,
                                            "agents": [prefix + "-a" + str(i) + ".service" for i in range(4)]})
    run(["systemd-run", "--no-ask-password", "--service-type=exec", "--unit=" + guard_unit, "--slice=" + slice_name,
         "--property=Description=" + guard_desc, "--property=RuntimeMaxSec=" + str(guard_max),
         "--property=NoNewPrivileges=yes", "--property=TimeoutStopSec=" + str(teardown),
         "--property=StandardOutput=append:" + str(root / "guard-service.log"), "--property=StandardError=inherit",
         PYTHON, "-I", "-B", str(SELF), "--guard", str(root)], timeout)
    units = {"guard": identity(guard_unit, guard_desc, timeout, os.path.realpath(PYTHON)), "agents": []}
    write_json(root / "units.json", units)
    for position, spec in enumerate(req["agents"]):
        unit = prefix + "-a" + str(position) + ".service"
        description = "FORMAL_REVIEW:" + req["tag"] + ":a" + str(position)
        argv = agent_argv(cfg, root, seed, position, spec["agent_id"], spec["ground_truth"])
        need(unit_show(unit, timeout)["LoadState"] == "not-found", "agent unit name collision")
        props = resource_properties(cfg["resources"], teardown) + [
            "Description=" + description, "RemainAfterExit=yes", "RuntimeMaxSec=" + str(req["runtime_max_seconds"]),
            "BindsTo=" + guard_unit, "After=" + guard_unit, "NoNewPrivileges=yes", "CapabilityBoundingSet=",
            "ProtectSystem=strict", "ReadWritePaths=" + str(root), "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes", "ProtectControlGroups=yes", "RestrictAddressFamilies=AF_UNIX AF_INET",
            "StandardOutput=append:" + str(root / ("agent-" + spec["agent_id"] + ".log")), "StandardError=inherit",
            "UnsetEnvironment=TRANSFER_SECRET HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy"]
        write_json(root / ("payload-a" + str(position) + ".json"),
                   {"role": "a" + str(position), "agent_id": spec["agent_id"], "argv": argv, "binary_sha256": cfg["agent_sha256"]})
        run(["systemd-run", "--no-ask-password", "--service-type=exec", "--slice=" + slice_name, "--unit=" + unit]
            + ["--property=" + p for p in props] + argv, timeout)
        saved = identity(unit, description, timeout, cfg["agent_binary"])
        need(saved["cgroup"] == "/" + slice_name + "/" + unit, "agent outside the run's slice")
        saved.update(role="a" + str(position), agent_id=spec["agent_id"], argv=argv)
        units["agents"].append(saved)
        write_json(root / "units.json", units, replace=True)
        try:
            write_json(root / ("counters-start-a" + str(position) + ".json"),
                       {"utc": utc(), "cpu_stat": counters(cgroup_read(saved["cgroup"], "cpu.stat")),
                        "memory_events": counters(cgroup_read(saved["cgroup"], "memory.events"))})
        except OSError:
            pass  # evidence only
    return {"run_dir": run_name(req), "units": units, "condition": condition, "seed": seed}


def status(cfg, req):
    timeout = cfg["timeouts"]["command_seconds"]
    root = private_run_dir(req)
    units = read_json(root / "units.json")
    agents = []
    for saved in units["agents"]:
        s = unit_show(saved["unit"], timeout)
        same = same_unit(saved, s)
        alive = same and s["ActiveState"] == "active" and s["MainPID"] == str(saved["pid"])
        exe_ok = False
        if alive:
            try:
                alive = process_start(saved["pid"]) == saved["proc_start_ticks"]
                exe_ok = exe_of(saved["pid"]) == cfg["agent_binary"]
            except OSError:
                alive = False
        log = root / ("agent-" + saved["agent_id"] + ".log")
        listening = log.exists() and ("agent " + saved["agent_id"] + " listening on targeted=") in log.read_text(errors="replace")
        memory_current = None
        try:
            memory_current = int(cgroup_read(saved["cgroup"], "memory.current").strip())
        except (OSError, ValueError, Refused):
            pass
        agents.append({"role": saved["role"], "agent_id": saved["agent_id"], "unit": saved["unit"], "same_unit": same,
                       "alive": alive, "exe_ok": exe_ok, "listening": listening, "argv": saved["argv"],
                       "active_state": s["ActiveState"], "result": s["Result"], "main_pid": s["MainPID"],
                       "exec_main_code": s["ExecMainCode"], "exec_main_status": s["ExecMainStatus"],
                       "memory_current": memory_current})
    g = unit_show(units["guard"]["unit"], timeout)
    return {"agents": agents, "guard_active": same_unit(units["guard"], g) and g["ActiveState"] == "active",
            "stopped": (root / "stopped.json").exists(), "meminfo": meminfo(), "utc": utc()}


class Peaks:
    """Per-agent memory peak (bytes): max of the guard samples and one read of
    cgroup memory.peak before the unit stops; systemd MemoryPeak if the cgroup
    is gone. Evidence only; never raises."""

    def __init__(self, prior=None):
        self.roles = prior or {}

    def note(self, role, value, source):
        e = self.roles.setdefault(role, {"peak_bytes": None, "sources": [], "errors": []})
        if value is not None:
            e["peak_bytes"] = value if e["peak_bytes"] is None else max(e["peak_bytes"], value)
            if source not in e["sources"]:
                e["sources"].append(source)

    def error(self, role, text):
        e = self.roles.setdefault(role, {"peak_bytes": None, "sources": [], "errors": []})
        if len(e["errors"]) < 5 and text not in e["errors"]:
            e["errors"].append(text[:200])

    def final(self, role, cgroup, unit, timeout):
        try:
            text = cgroup_read(cgroup, "memory.peak").strip()
            need(text.isdigit(), "memory.peak not an integer")
            self.note(role, int(text), "cgroup memory.peak (before stop)")
            return
        except Exception as e:
            self.error(role, "final cgroup: " + type(e).__name__ + ": " + str(e))
        try:
            _, out, _ = run(["systemctl", "show", "--property=MemoryPeak", "--value", unit], timeout, False)
            if out.strip().isdigit():
                self.note(role, int(out.strip()), "systemd MemoryPeak (before stop)")
            else:
                self.error(role, "systemd MemoryPeak: " + (out.strip() or "empty")[:40])
        except Exception as e:
            self.error(role, "systemd MemoryPeak: " + type(e).__name__ + ": " + str(e))


def stop_unit(saved, timeout):
    s = unit_show(saved["unit"], timeout)
    if s["LoadState"] == "not-found":
        return "absent"
    need(same_unit(saved, s), "unit identity changed; not stopped: " + saved["unit"])
    run(["systemctl", "stop", saved["unit"]], timeout)
    after = unit_show(saved["unit"], timeout)
    need(after["LoadState"] == "not-found" or after["ActiveState"] in ("inactive", "failed"), "unit still active: " + saved["unit"])
    return "stopped"


def stop(cfg, req):
    timeout, teardown = cfg["timeouts"]["command_seconds"], cfg["timeouts"]["teardown_seconds"]
    root = private_run_dir(req)
    if (root / "stopped.json").exists():
        return read_json(root / "stopped.json")
    units = read_json(root / "units.json") if (root / "units.json").exists() else {"guard": None, "agents": []}
    intent = read_json(root / "units-intent.json") if (root / "units-intent.json").exists() else {"agents": []}
    registered = {a["unit"] for a in units["agents"]}
    errors = [u + ": intended but never registered (exact target unknown; manual review)"
              for u in intent["agents"] if u not in registered and unit_show(u, timeout)["LoadState"] != "not-found"]
    prior = read_json(root / "guard-memory.json")["roles"] if (root / "guard-memory.json").exists() else None
    peaks = Peaks(prior)
    results = {}
    # Agents first (memory.peak is read while each cgroup exists); only then
    # the guard is asked to end: the Agents are BindsTo= the guard, so ending
    # it first would stop them before their peaks were read.
    for saved in reversed(units["agents"]):
        peaks.final(saved["role"], saved["cgroup"], saved["unit"], timeout)
        try:
            write_json(root / ("counters-end-" + saved["role"] + ".json"),
                       {"utc": utc(), "cpu_stat": counters(cgroup_read(saved["cgroup"], "cpu.stat")),
                        "memory_events": counters(cgroup_read(saved["cgroup"], "memory.events"))}, replace=True)
        except (OSError, Refused):
            pass
        try:
            results[saved["role"]] = stop_unit(saved, teardown + timeout)
        except Exception as e:
            errors.append(saved["unit"] + ": " + str(e))
    if not (root / "stop-requested.json").exists():
        write_json(root / "stop-requested.json", {"utc": utc()})
    if units.get("guard"):
        deadline = time.monotonic() + teardown
        while time.monotonic() < deadline and unit_show(units["guard"]["unit"], timeout)["ActiveState"] == "active":
            time.sleep(0.2)  # the guard exits on stop-requested.json; stop it otherwise
        try:
            results["guard"] = stop_unit(units["guard"], teardown + timeout)
        except Exception as e:
            errors.append("guard: " + str(e))
        slice_name = units["guard"]["unit"].rsplit("-guard.service", 1)[0] + ".slice"
        group = CGROUP_ROOT / slice_name
        try:
            populated = counters((group / "cgroup.events").read_text()).get("populated", 0) if group.exists() else 0
            if populated:
                errors.append(slice_name + ": still populated; never stops foreign processes")
            elif not slice_is_free(slice_show(slice_name, timeout), group.exists()):
                run(["systemctl", "stop", slice_name], timeout, False)
        except Exception as e:
            errors.append(slice_name + ": " + str(e))
    write_json(root / "memory-peak.json", {"schema": "s2-memory-peak-v1", "host": "CP2222",
                                           "note": "evidence only; bytes; max over guard samples of cgroup memory.peak and one read before stop",
                                           "roles": peaks.roles}, replace=True)
    record = {"utc": utc(), "results": results, "errors": errors, "cleanup_complete": not errors}
    write_json(root / "stopped.json", record)
    return record


def collect(cfg, req):
    root = private_run_dir(req)
    need((root / "stopped.json").exists(), "collect only after stop")
    buffer, files, total = io.BytesIO(), {}, 0
    with tarfile.open(fileobj=buffer, mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
        for path in sorted(root.rglob("*")):
            s = os.lstat(path)
            rel = path.relative_to(root).as_posix()
            if stat.S_ISDIR(s.st_mode):
                continue
            need(stat.S_ISREG(s.st_mode), "run directory holds a non-regular file: " + rel)
            data = path.read_bytes()
            total += len(data)
            need(total <= MAX_COLLECT_BYTES, "run directory exceeds the collect limit")
            info = tarfile.TarInfo(rel)
            info.size, info.mtime, info.mode = len(data), int(s.st_mtime), 0o600
            tar.addfile(info, io.BytesIO(data))
            files[rel] = sha_bytes(data)
    blob = buffer.getvalue()
    return {"run_dir": run_name(req), "files": files, "tar_gz_sha256": sha_bytes(blob),
            "tar_gz_b64": base64.b64encode(blob).decode("ascii")}


# ---------------------------------------------------------------- guard mode (systemd only)

def guard(root):
    """Per-run host and Agent sampler; ends on stop-requested.json (or its
    RuntimeMaxSec, which also stops the Agents through BindsTo)."""
    root = Path(root)
    need(root.parent == RUNS and os.lstat(root).st_uid == 0, "guard run directory outside " + str(RUNS))
    cfg, _ = load_config()
    poll = cfg["guard"]["poll_seconds"]
    peaks = Peaks()
    last = time.monotonic()
    while not (root / "stop-requested.json").exists():
        units = read_json(root / "units.json") if (root / "units.json").exists() else {"agents": []}
        sample = {"utc": utc(), "monotonic": time.monotonic(), "meminfo": meminfo(), "host_psi": host_psi(), "agents": {}}
        sample["gap_seconds"] = round(sample["monotonic"] - last, 3)
        last = sample["monotonic"]
        for saved in units["agents"]:
            row = {}
            for name in ("memory.peak", "memory.current", "memory.events", "cpu.stat", "memory.pressure", "cpu.pressure"):
                try:
                    row[name] = cgroup_read(saved["cgroup"], name)
                except (OSError, Refused) as e:
                    row[name] = None
                    peaks.error(saved["role"], "sample " + name + ": " + type(e).__name__)
            if row.get("memory.peak") and row["memory.peak"].strip().isdigit():
                peaks.note(saved["role"], int(row["memory.peak"].strip()), "cgroup memory.peak (guard samples)")
            sample["agents"][saved["role"]] = row
        append_json(root / "cp2-guard.jsonl", sample)
        write_json(root / "guard-memory.json", {"roles": peaks.roles}, replace=True)
        time.sleep(poll)
    return 0


# ---------------------------------------------------------------- entry points

def handle(raw):
    req = parse_request(raw)
    cfg, cfg_sha = load_config()
    if req["action"] == "probe":
        return probe(cfg, cfg_sha)
    if req["action"] == "start":
        return start(cfg, cfg_sha, req)
    return {"status": status, "stop": stop, "collect": collect}[req["action"]](cfg, req)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv:
        if len(argv) == 2 and argv[0] == "--guard" and not os.environ.get("SSH_CONNECTION") \
                and not os.environ.get("SSH_ORIGINAL_COMMAND"):
            try:
                return guard(argv[1])
            except Exception as e:
                print(json.dumps({"ok": False, "error": "guard: " + str(e)}), flush=True)
                return 2
        print(json.dumps({"ok": False, "error": "no command-line arguments are accepted"}), flush=True)
        return 2
    response = {"ok": False}
    try:
        need(not os.environ.get("SSH_ORIGINAL_COMMAND"), "a remote command is not accepted (forced command only)")
        need(os.geteuid() == 0, "root required")
        raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
        response = {"ok": True, "result": handle(raw)}
    except Refused as e:
        response = {"ok": False, "error": str(e)}
    except Exception as e:
        response = {"ok": False, "error": type(e).__name__ + ": " + str(e)}
    try:
        append_json(BASE / "ctl-log.jsonl", {"utc": utc(), "ok": response["ok"], "error": response.get("error", ""),
                                             "result_sha256": sha_bytes(json.dumps(response, sort_keys=True).encode())})
    except OSError:
        pass
    sys.stdout.write(json.dumps(response, sort_keys=True) + "\n")
    sys.stdout.flush()
    return 0 if response["ok"] else 2


if __name__ == "__main__":
    sys.exit(main())
