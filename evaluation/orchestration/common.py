"""Shared stdlib-only helpers. DELIVERY ONLY: no execution authorized."""
import hashlib
import json
import os
import re
import stat
import subprocess
import time
import uuid
from pathlib import Path

FROZEN = "91402b2fd4d28f0fe480865b88e45e5e48c1c963"
ANALYSIS = "fee5de2dca522346d4492f210ff82720889b1fc8"
SG, DC = "198.51.100.7", "192.0.2.10"
FIXTURE_BYTES, CHUNK_BYTES = 67108864, 262144
PUBLIC_KEY = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
PUBLIC_IV = "000102030405060708090a0b0c0d0e0f"
BINARY_SHA = {
    "sender": "925d0cc343e296768e5932ad66b209683c37d94b74343b61b5bbd1fddf65b50f",
    "receiver": "11700dc8466994ae975de9819fe27088f3808f73ee07c247e5071b0e0589a386",
    "agent": "3a5a3d876f966b4ffff4475d96b9ff2901bb7760755ce86fa31620c2c01607ff",
    "coordinator": "38d936b5c9000c001e88179f47273c962c99b64c3ce5cd9b74b81d11082afc63",
}


class EvidenceError(RuntimeError):
    pass


def need(ok, message):
    if not ok:
        raise EvidenceError(message)


def utc():
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="microseconds")


def sha(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda: f.read(1048576), b""):
            h.update(block)
    return h.hexdigest()


def canonical(path, existing=True):
    p = Path(path)
    need(p.is_absolute() and not re.search(r"\s", str(p)), "absolute non-whitespace path required")
    resolved = p.resolve(strict=existing)
    need(str(p) == str(resolved) and str(p) != "/", "symlink/noncanonical/root path rejected")
    return p


def trusted_file(path):
    p = canonical(path)
    s = p.stat()
    need(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and not s.st_mode & 0o022,
         "file must be owned by invoking user and not group/world writable")
    return p


def new_dir(path):
    p = canonical(path, existing=False)
    canonical(p.parent)
    need(not p.exists(), "evidence directory already exists; never overwrite")
    p.mkdir(mode=0o700)
    private_dir(p)
    return p


def private_dir(path):
    p = canonical(path)
    s = p.stat()
    need(s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == 0o700 and p.is_dir(),
         "evidence directory identity/mode must be owner/0700")
    return p


def read_json(path):
    return json.loads(trusted_file(path).read_text(encoding="utf-8"))


def write_json(path, data, replace=False):
    p = Path(path)
    private_dir(p.parent)
    if not replace:
        need(not p.exists() and not p.is_symlink(), "immutable evidence already exists")
    else:
        need(not p.is_symlink(), "evidence symlink rejected")
    tmp = p.parent / (".pending-" + uuid.uuid4().hex)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, ensure_ascii=False, sort_keys=True, allow_nan=False)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, p)
    dfd = os.open(p.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def append_json(path, data):
    private_dir(Path(path).parent)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(data, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n")
        f.flush()
        os.fsync(f.fileno())


def failure(root, location, operation, code, reason):
    row = {"failure_1_utc": utc(), "failure_2_location": location,
           "failure_3_command_redacted": operation, "failure_4_exit": code,
           "reason": str(reason), "action": "STOP"}
    print(json.dumps(row, ensure_ascii=False), flush=True)
    if root:
        append_json(Path(root) / "exceptions.jsonl", row)


def command(root, argv, timeout, check=True):
    need(isinstance(timeout, (int, float)) and timeout > 0, "command deadline required")
    # argv lists only; no shell interpolation and no environment/secret dump.
    clean = os.environ.copy()
    for key in list(clean):
        if key.lower().endswith("_proxy") or key == "TRANSFER_SECRET":
            del clean[key]
    started = utc()
    try:
        p = subprocess.run([str(x) for x in argv], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=timeout, check=False, shell=False, env=clean)
        out, err = p.stdout.decode("utf-8", "strict"), p.stderr.decode("utf-8", "strict")
        append_json(Path(root) / "commands.jsonl",
                    {"utc": started, "argv": [str(x) for x in argv], "exit": p.returncode,
                     "stdout": out, "stderr": err})
        if check and p.returncode:
            failure(root, "command", " ".join(map(str, argv)), p.returncode, "COMMAND_FAILED")
            raise EvidenceError("command failed: " + str(argv[0]))
        return p.returncode, out, err
    except subprocess.TimeoutExpired:
        failure(root, "command", " ".join(map(str, argv)), 124, "COMMAND_TIMEOUT")
        raise EvidenceError("command deadline: " + str(argv[0]))


def positive(value, name, integer=False):
    need(isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0,
         "TBD/invalid required value: " + name)
    if integer:
        need(isinstance(value, int), "integer required: " + name)
    return value


def load_profile(path, roles):
    p = read_json(path)
    # S2 copy: the S2 profile schema and approvals (pre-registration S2 v0.2.2).
    need(p.get("schema") == "s2-linux-profile-v1", "profile schema mismatch")
    need(p.get("approved_for") in ("s2_pilot_candidate", "s2_frozen")
         and isinstance(p.get("review_receipt"), str) and p["review_receipt"],
         "profile review/candidate approval missing")
    clock = p["clock"]
    need(isinstance(clock["uncertainty_seconds"], (int, float))
         and not isinstance(clock["uncertainty_seconds"], bool)
         and clock["uncertainty_seconds"] >= 0
         and re.fullmatch(r"[a-f0-9]{64}", clock["evidence_sha256"] or ""),
         "measured clock uncertainty/evidence SHA required")
    for role in roles:
        r = p["resources"][role]
        for key in ("cpu_percent", "cpu_weight", "memory_high_bytes", "memory_max_bytes", "tasks_max"):
            positive(r.get(key), role + "." + key, integer=True)
        need(r["memory_high_bytes"] <= r["memory_max_bytes"] and r["cpu_weight"] <= 10000,
             "invalid memory/CPUWeight relation")
    for key in ("poll_seconds", "max_sample_gap_seconds", "mem_available_min_kib",
                "cpu_some_avg10", "memory_full_avg10", "io_full_avg10", "consecutive_samples"):
        positive(p["guard"].get(key), "guard." + key, integer=(key == "consecutive_samples"))
    need(p["guard"]["max_sample_gap_seconds"] >= p["guard"]["poll_seconds"],
         "guard gap smaller than poll period")
    for key in ("command_seconds", "fixture_seconds", "teardown_seconds", "startup_total_seconds"):
        positive(p["timeouts"].get(key), "timeouts." + key)
    return p


def resource_properties(resource, stop_seconds=5):
    positive(stop_seconds, "unit stop timeout")
    return ["CPUQuota=" + str(resource["cpu_percent"]) + "%",
            "CPUWeight=" + str(resource["cpu_weight"]),
            "MemoryHigh=" + str(resource["memory_high_bytes"]),
            "MemoryMax=" + str(resource["memory_max_bytes"]), "MemorySwapMax=0",
            "TasksMax=" + str(resource["tasks_max"]), "CPUAccounting=yes",
            "MemoryAccounting=yes", "TasksAccounting=yes", "Restart=no",
            "OOMPolicy=stop", "KillMode=control-group", "TimeoutStopSec=" + str(stop_seconds)]


def unit_show(root, name, timeout, runner=None):
    need(re.fullmatch(r"fl2[a-zA-Z0-9]+(?:-[a-zA-Z0-9]+)?\.(?:service|slice)", name) is not None,
         "unit name outside delivery namespace")
    keys = ("Id", "LoadState", "ActiveState", "SubState", "Description", "InvocationID",
            "MainPID", "ExecMainPID", "ExecMainStartTimestampMonotonic", "ControlGroup",
            "ExecMainCode", "ExecMainStatus", "Result")
    _, out, _ = (command if runner is None else runner)(
        root, ["systemctl", "show", "--all", name]
        + ["--property=" + k for k in keys], timeout)
    rows = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    need(set(keys) <= set(rows), "systemctl required property absent")
    return rows


def process_start(pid):
    text = Path("/proc/" + str(pid) + "/stat").read_text()
    return text[text.rfind(")") + 2:].split()[19]  # Linux stat field 22, not PID alone.


def identity(root, unit, description, timeout, expected_exe=None):
    s = unit_show(root, unit, timeout)
    need(s["LoadState"] == "loaded" and s["ActiveState"] == "active"
         and s["Description"] == description and s["Id"] == unit,
         "unit not active/owned")
    need(re.fullmatch(r"[a-f0-9]{32}", s["InvocationID"]) is not None
         and s["MainPID"].isdigit() and int(s["MainPID"]) > 0
         and s["ExecMainPID"] == s["MainPID"]
         and s["ExecMainStartTimestampMonotonic"].isdigit(),
         "unit identity not verified")
    pid = int(s["MainPID"])
    proc_group = Path("/proc/" + str(pid) + "/cgroup").read_text()
    need("0::" + s["ControlGroup"] + "\n" in proc_group, "PID/cgroup mismatch")
    exe = os.readlink("/proc/" + str(pid) + "/exe")
    if expected_exe:
        need(exe == str(Path(expected_exe).resolve()), "unit executable mismatch")
    return {"unit": unit, "description": description, "invocation_id": s["InvocationID"],
            "pid": pid, "proc_start_ticks": process_start(pid),
            "exec_start_monotonic_usec": s["ExecMainStartTimestampMonotonic"],
            "cgroup": s["ControlGroup"], "exe": exe}


def assert_identity(root, saved, timeout, active=True, runner=None):
    s = unit_show(root, saved["unit"], timeout, runner=runner)
    need(s["Description"] == saved["description"]
         and s["InvocationID"] == saved["invocation_id"]
         and s["ExecMainPID"] == str(saved["pid"])
         and s["ExecMainStartTimestampMonotonic"] == saved["exec_start_monotonic_usec"]
         and s["ControlGroup"] in (saved["cgroup"], "" if not active else saved["cgroup"]),
         "unit identity changed; exact action paused")
    if active:
        need(s["ActiveState"] == "active" and s["MainPID"] == str(saved["pid"])
             and process_start(saved["pid"]) == saved["proc_start_ticks"],
             "owned process died/changed")
    return s


def stop_owned(root, saved, timeout):
    s = unit_show(root, saved["unit"], timeout)
    if s["LoadState"] == "not-found":
        p = Path("/sys/fs/cgroup") / saved["cgroup"].lstrip("/")
        need(not p.exists() or counter_rows(p / "cgroup.events").get("populated") == 0,
             "stopped unit unloaded but cgroup still populated")
        return
    s = assert_identity(root, saved, timeout, active=False)
    if s["ActiveState"] not in ("inactive", "failed"):
        command(root, ["systemctl", "stop", saved["unit"]], timeout)
    s = unit_show(root, saved["unit"], timeout)
    if s["LoadState"] == "not-found":
        p = Path("/sys/fs/cgroup") / saved["cgroup"].lstrip("/")
        need(not p.exists() or counter_rows(p / "cgroup.events").get("populated") == 0,
             "unloaded unit still has live cgroup")
        return
    s = assert_identity(root, saved, timeout, active=False)
    need(s["ActiveState"] in ("inactive", "failed") and s["MainPID"] == "0",
         "owned unit still active")


def cgroup_path(group):
    need(group.startswith("/") and ".." not in group.split("/") and not group.endswith(" (deleted)"),
         "invalid cgroup path")
    p = Path("/sys/fs/cgroup") / group.lstrip("/")
    need(p.resolve(strict=True) == p, "cgroup symlink rejected")
    return p


def counter_rows(path):
    result = {}
    for line in Path(path).read_text().splitlines():
        fields = line.split()
        need(len(fields) == 2 and fields[1].isdigit(), "invalid key/value kernel counter")
        need(fields[0] not in result, "duplicate kernel counter")
        result[fields[0]] = int(fields[1])
    return result


def psi(path):
    rows = {}
    for line in Path(path).read_text().splitlines():
        fields = line.split()
        need(fields and fields[0] not in rows, "bad PSI line")
        values = dict(x.split("=", 1) for x in fields[1:])
        need(set(("avg10", "avg60", "avg300", "total")) <= set(values), "PSI fields absent")
        rows[fields[0]] = {k: float(v) for k, v in values.items()}
    need("some" in rows and "full" in rows, "PSI some/full required")
    return rows


def snapshot(group):
    p = cgroup_path(group)
    cpu = counter_rows(p / "cpu.stat")
    mem = counter_rows(p / "memory.events")
    need({"nr_throttled", "throttled_usec"} <= set(cpu), "cpu.stat throttling fields absent")
    need({"oom", "oom_kill"} <= set(mem), "OOM fields absent")
    available = [l.split()[1] for l in Path("/proc/meminfo").read_text().splitlines()
                 if l.startswith("MemAvailable:")]
    need(len(available) == 1 and available[0].isdigit(), "MemAvailable unknown")
    vm = counter_rows("/proc/vmstat")
    need("oom_kill" in vm, "host OOM counter unknown")
    return {"utc": utc(), "monotonic": time.monotonic(), "cpu_stat": cpu, "memory_events": mem,
            "host_oom_kill": vm["oom_kill"],
            "mem_available_kib": int(available[0]),
            "host_psi": {k: psi("/proc/pressure/" + k) for k in ("cpu", "memory", "io")},
            "cgroup_psi": {k: psi(p / (k + ".pressure")) for k in ("cpu", "memory", "io")}}


def throttle_delta(start, end):
    need(end["monotonic"] >= start["monotonic"], "counter time reversed")
    delta = {k: end["cpu_stat"][k] - start["cpu_stat"][k]
             for k in ("nr_throttled", "throttled_usec")}
    need(all(x >= 0 for x in delta.values()), "counter reset; no same-cgroup proof")
    return {"start": start["cpu_stat"], "end": end["cpu_stat"], "delta": delta,
            "span_seconds": end["monotonic"] - start["monotonic"]}


def pressure_fault(sample, baseline, guard, counts):
    need(sample["mem_available_kib"] >= guard["mem_available_min_kib"], "MemAvailable guard")
    need(sample["host_oom_kill"] == baseline["host_oom_kill"], "host OOM guard")
    need(all(sample["memory_events"][k] == baseline["memory_events"][k]
             for k in ("oom", "oom_kill")), "OOM guard")
    for scope in ("host_psi", "cgroup_psi"):
        for metric, family, row in (("cpu_some_avg10", "cpu", "some"),
                                   ("memory_full_avg10", "memory", "full"),
                                   ("io_full_avg10", "io", "full")):
            key = scope + "." + metric
            counts[key] = counts.get(key, 0) + 1 if sample[scope][family][row]["avg10"] >= guard[metric] else 0
            need(counts[key] < guard["consecutive_samples"], "sustained PSI " + key)


def verify_binary(path, role):
    p = trusted_file(path)
    need(os.access(p, os.X_OK) and sha(p) == BINARY_SHA[role], "frozen binary SHA mismatch")
    return str(p)


def verify_delivery(directory):
    base = canonical(directory)
    sums = trusted_file(base / "A-SHA256SUMS").read_text().splitlines()
    need(sums, "delivery manifest absent")
    for line in sums:
        digest, member = line.split("  ", 1)
        need(re.fullmatch(r"[a-f0-9]{64}", digest) and re.fullmatch(r"[A-Za-z0-9_.-]+", member),
             "unsafe delivery manifest entry")
        need(sha(trusted_file(base / member)) == digest, "delivery SHA mismatch: " + member)


def verify_resources(root, saved, resource, timeout):
    iface = "org.freedesktop.systemd1.Slice" if saved["unit"].endswith(".slice") else "org.freedesktop.systemd1.Service"
    escaped = "".join(c if c.isalnum() else "_" + format(ord(c), "02x") for c in saved["unit"])
    bus_path = "/org/freedesktop/systemd1/unit/" + escaped
    for key, expected in (("CPUQuotaPerSecUSec", resource["cpu_percent"] * 10000),
                          ("CPUWeight", resource["cpu_weight"]),
                          ("MemoryHigh", resource["memory_high_bytes"]),
                          ("MemoryMax", resource["memory_max_bytes"]),
                          ("MemorySwapMax", 0), ("TasksMax", resource["tasks_max"])):
        _, out, _ = command(root, ["busctl", "--system", "get-property",
                                  "org.freedesktop.systemd1", bus_path, iface, key], timeout)
        need(out.strip() == "t " + str(expected), "typed resource property mismatch: " + key)

