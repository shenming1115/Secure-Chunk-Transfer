"""SG batch controller/guard/finalizer. MANUAL REVIEW ONLY, never SSH."""
import argparse
import datetime
import json
import os
import re
import signal
import sys
import time
import uuid
import hashlib
import subprocess
import common as _common
from pathlib import Path
from common import *

SCRIPT = str(Path(__file__).resolve())
PYTHON = "/usr/bin/python3"
_RAW_COMMAND = command
_LAST_READONLY_OUTPUTS = {}


def compact_readonly_command(root, argv, timeout, check=True):
    """Loop-only logging: hashes of RAW bytes; full last outputs retained for anomaly."""
    allowed = (argv[:2] == ["systemctl", "show"] or argv[:2] == ["birdc", "show"]
               or argv[:4] == ["ss", "-H", "-lntp", "( sport = :9000 )"])
    if not allowed:
        return _RAW_COMMAND(root, argv, timeout, check)
    try:
        result = subprocess.run(list(map(str, argv)), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=timeout, check=False, shell=False)
    except subprocess.TimeoutExpired as e:
        _LAST_READONLY_OUTPUTS[" ".join(argv)] = {
            "stdout_hex": (e.stdout or b"").hex(), "stderr_hex": (e.stderr or b"").hex(),
            "encoding": "raw-bytes-hex"}
        raise EvidenceError("readonly command timeout")
    out, err = result.stdout.decode("utf-8", "strict"), result.stderr.decode("utf-8", "strict")
    _LAST_READONLY_OUTPUTS[" ".join(argv)] = {"stdout": out, "stderr": err, "encoding": "UTF-8"}
    append_json(root / "commands.jsonl",
                {"argv": list(map(str, argv)), "exit": result.returncode,
                 "output_hash_encoding": "SHA256-of-raw-stdout/stderr-bytes; UTF-8-decoded-for-parser",
                 "stdout_sha256": hashlib.sha256(result.stdout).hexdigest(),
                 "stderr_sha256": hashlib.sha256(result.stderr).hexdigest()})
    if check and result.returncode:
        raise EvidenceError("readonly command failed: " + str(argv[0]))
    return result.returncode, out, err


class StopBatch(Exception):
    def __init__(self, reason, normal=False):
        super().__init__(reason)
        self.normal = normal


def copy_private(src, dst):
    import shutil
    need(not Path(dst).exists(), "copy must not overwrite evidence")
    shutil.copyfile(trusted_file(src), dst)
    os.chmod(dst, 0o600)
    need(sha(src) == sha(dst), "copy SHA mismatch")


def profile_for(root):
    return load_profile(root / "profile.json", ("sg_sender", "sg_guard"))


def bird(root, timeout):
    _, out, _ = command(root, ["birdc", "show", "protocols", "upstream_v6"], timeout)
    rows = [line.strip() for line in out.splitlines() if line.startswith("upstream_v6 ")]
    need(len(rows) == 1 and "Established" in rows[0], "BIRD upstream_v6 not Established")
    # Preserve whole row: protocol/table/state/since/info, never parse since as a wall clock.
    return rows[0]


def record_bird_all(root, timeout, name):
    _, out, _ = command(root, ["birdc", "show", "protocols", "all", "upstream_v6"], timeout)
    write_json(root / name, {"utc": utc(), "raw": out})


def rule_tokens(line):
    import shlex
    row = shlex.split(line)
    if row and row[0] == "ufw":
        row = row[1:]
    if "comment" in row:
        row = row[:row.index("comment")]
    return row


def ufw_prepare(root, cfg, timeout):
    _, status, _ = command(root, ["ufw", "status", "verbose"], timeout)
    need("Status: active" in status, "UFW must already be active")
    before = sha("/etc/ufw/user.rules")
    need(before == cfg["ufw_reviewed_rules_sha256"], "UFW reviewed baseline SHA changed")
    _, added, _ = command(root, ["ufw", "show", "added"], timeout)
    write_json(root / "ufw-show-added-before.json", {"utc": utc(), "raw": added})
    for line in added.splitlines():
        t = rule_tokens(line)
        if "allow" in t and ("9000" in t or "9000/tcp" in t):
            need("from" in t and t[t.index("from") + 1] == DC,
                 "broad port9000 allow rule; stop, do not modify other rules")
    tokens = cfg["ufw_rule"]
    existing = [line for line in added.splitlines() if rule_tokens(line) == tokens]
    # The operator-approved hash covers application profiles/ranges/other rules.
    # Never infer safety from a loose grep; exact source restriction review is mandatory.
    need(cfg["ufw_source_restriction_reviewed"] is True, "source restriction review absent")
    need(len(existing) <= 1, "duplicate existing exact UFW rule")
    if existing:
        write_json(root / "ufw-ownership.json",
                   {"owned": False, "before_sha": before, "rule": tokens, "reused": existing[0]})
        return
    comment = cfg["tag"]
    need(comment not in added, "UFW ownership comment collision")
    write_json(root / "ufw-intent.json", {"before_sha": before, "rule": tokens, "comment": comment})
    command(root, ["ufw"] + tokens + ["comment", comment], timeout)
    _, after, _ = command(root, ["ufw", "show", "added"], timeout)
    write_json(root / "ufw-show-added-after.json", {"utc": utc(), "raw": after})
    owned = [line for line in after.splitlines()
             if comment in line and rule_tokens(line) == tokens]
    need(len(owned) == 1, "new exact UFW rule not proven; stop for manual review")
    write_json(root / "ufw-ownership.json",
               {"owned": True, "before_sha": before, "after_sha": sha("/etc/ufw/user.rules"),
                "rule": tokens, "comment": comment, "exact_line": owned[0]})


def ufw_rollback(root, timeout, readonly=False):
    receipt = root / "ufw-ownership.json"
    if not receipt.exists():
        need(not (root / "ufw-intent.json").exists(),
             "UFW mutation without ownership receipt; exact rule needs manual review")
        return "NO_MUTATION"
    r = read_json(receipt)
    if not r["owned"]:
        if readonly:
            need(sha("/etc/ufw/user.rules") == r["before_sha"], "reused rule baseline changed")
        return "EXISTING_RULE_RETAINED"
    _, out, _ = command(root, ["ufw", "show", "added"], timeout)
    if r["exact_line"] not in out.splitlines():
        need(r["comment"] not in out, "owned rule changed; manual review required")
        need(sha("/etc/ufw/user.rules") == r["before_sha"],
             "absent exact UFW rule did not restore baseline")
        if (root / "ufw-rollback.json").exists():
            recorded = read_json(root / "ufw-rollback.json")
            need(recorded["status"] in ("OWN_EXACT_RULE_REMOVED", "OWN_EXACT_RULE_ABSENT_VERIFIED")
                 and recorded["restored_sha"] == r["before_sha"], "rollback receipt mismatch")
            return recorded["status"]
        write_json(root / "ufw-rollback.json",
                   {"utc": utc(), "status": "OWN_EXACT_RULE_ABSENT_VERIFIED",
                    "restored_sha": r["before_sha"], "exact_line": r["exact_line"]})
        return "OWN_EXACT_RULE_ABSENT_VERIFIED"
    need(not (root / "ufw-rollback.json").exists(), "recorded rollback rule reappeared")
    need(not readonly, "manual recovery is read-only; exact rule still present")
    need(sha("/etc/ufw/user.rules") == r["after_sha"],
         "UFW rules changed; own load stopped, exact rule retained for manual review")
    command(root, ["ufw", "--force", "delete"] + r["rule"], timeout)
    _, out, _ = command(root, ["ufw", "show", "added"], timeout)
    need(r["exact_line"] not in out.splitlines() and r["comment"] not in out, "owned rule still present")
    need(sha("/etc/ufw/user.rules") == r["before_sha"], "UFW rollback did not restore baseline")
    write_json(root / "ufw-rollback.json", {"utc": utc(), "status": "OWN_EXACT_RULE_REMOVED",
                                         "restored_sha": r["before_sha"]})
    return "OWN_EXACT_RULE_REMOVED"


def listener(root, sender, timeout):
    _, out, _ = command(root, ["ss", "-H", "-lntp", "( sport = :9000 )"], timeout)
    lines = out.splitlines()
    need(len(lines) == 1 and SG + ":9000" in lines[0]
         and re.search(r"\bpid=" + str(sender["pid"]) + r",", lines[0]),
         "SG listener is absent/foreign/wrong address")
    return lines[0]


def start(args):
    need(os.geteuid() == 0, "manual approved root invocation required; never sudo automatically")
    profile = load_profile(args.profile, ("sg_sender", "sg_guard"))
    need(0 < args.lifetime_seconds <= 14400, "explicit lifetime must be 1..14400 seconds")
    need(re.fullmatch("[a-f0-9]{64}", args.ufw_reviewed_rules_sha256), "reviewed UFW SHA required")
    # S2 copy: S2 delivery, the S2 build's Sender and the batch's S2 fixture.
    # Imported here, not at module level, so guard/stop/finalize never depend on it (review C).
    import s2_support
    s2_support.verify_s2_delivery(Path(SCRIPT).parent)
    sender = s2_support.verify_s2_binary(args.sender, profile["s2_sut"]["binaries"]["sender"])
    fixture = read_json(args.fixture_receipt)
    need(fixture["host"] == "SG" and fixture["schema"] == "public-fixture-s2-v1"
         and fixture.get("fixture") in s2_support.FIXTURE_BY_MIB.values(), "SG public fixture receipt mismatch")
    s2_support.check_fixture_receipt(fixture, fixture["fixture"])
    source = trusted_file(Path(args.fixture_receipt).parent / "source.bin")
    need(source.stat().st_size == fixture["size_bytes"] and sha(source) == fixture["source_sha256"],
         "SG source/receipt mismatch")
    root = new_dir(args.batch_dir)
    try:
        copy_private(args.profile, root / "profile.json")
        copy_private(source, root / "source.bin")
        write_json(root / "fixture.json", fixture)
        timeout = profile["timeouts"]["command_seconds"]
        _, addresses, _ = command(root, ["ip", "-4", "-json", "address", "show"], timeout)
        interfaces = [row["ifname"] for row in json.loads(addresses)
                      if any(a.get("local") == SG for a in row.get("addr_info", []))]
        need(len(interfaces) == 1 and re.fullmatch(r"[A-Za-z0-9_.-]+", interfaces[0]),
             "SG IPv4 interface not uniquely verified")
        _, ports, _ = command(root, ["ss", "-H", "-lntp", "( sport = :9000 )"], timeout)
        need(not ports.strip(), "SG Sender port already owned; stop before mutation")
        tag = "fl2sg" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S") + uuid.uuid4().hex[:8]
        cfg = {"schema": "sg-batch-config-v1", "tag": tag, "batch_dir": str(root),
               "created_utc": utc(), "created_monotonic": time.monotonic(),
               "lifetime_seconds": args.lifetime_seconds,
               "sender_binary": sender, "sender_sha256": sha(sender), "frozen_commit": profile["s2_sut"]["commit"],
               "profile_sha256": sha(root / "profile.json"), "fixture": fixture,
               "guard_unit": tag + "-guard.service", "sender_unit": tag + "-sender.service",
               "ufw_reviewed_rules_sha256": args.ufw_reviewed_rules_sha256,
               "ufw_source_restriction_reviewed": args.ufw_source_restriction_reviewed,
               "ufw_rule": ["allow", "in", "on", interfaces[0],
                            "from", DC, "to", SG, "port", "9000", "proto", "tcp"]}
        need(cfg["ufw_source_restriction_reviewed"], "explicit source-only UFW review required")
        write_json(root / "batch-config.json", cfg)
        description = "FORMAL_REVIEW:" + tag + ":guard"
        need(unit_show(root, cfg["guard_unit"], timeout)["LoadState"] == "not-found",
             "guard name collision")
        props = resource_properties(profile["resources"]["sg_guard"],
                                    stop_seconds=profile["timeouts"]["teardown_seconds"]) + [
            "Description=" + description, "RuntimeMaxSec=" + str(args.lifetime_seconds),
            "RemainAfterExit=no", "NoNewPrivileges=yes",
            "ExecStopPost=" + PYTHON + " " + SCRIPT + " finalize --batch-dir " + str(root),
            "StandardOutput=append:" + str(root / "guard-service.log"), "StandardError=inherit"]
        command(root, ["systemd-run", "--no-ask-password", "--service-type=exec",
                       "--unit=" + cfg["guard_unit"]] + ["--property=" + x for x in props] +
                [PYTHON, SCRIPT, "guard", "--batch-dir", str(root)], timeout)
        end = time.monotonic() + profile["timeouts"]["startup_total_seconds"]
        while time.monotonic() < end:
            if (root / "batch-start.json").exists():
                print("SG_BATCH_READY", root, sha(root / "batch-start.json"), flush=True)
                return 0
            s = unit_show(root, cfg["guard_unit"], timeout)
            need(s["ActiveState"] not in ("failed", "inactive"), "guard startup died")
            time.sleep(profile["guard"]["poll_seconds"])
        # No unverified name-only stop. Guard will stop via RuntimeMax/ExecStopPost.
        if (root / "guard-identity.json").exists():
            stop_owned(root, read_json(root / "guard-identity.json"),
                       2 * profile["timeouts"]["teardown_seconds"] + timeout)
        raise EvidenceError("SG startup gate timeout; batch stopped or bounded; inspect receipt")
    except Exception as e:
        failure(root, "sg.start", "start bounded own batch", 2, str(e))
        return 2


def guard(args):
    global command
    root = private_dir(args.batch_dir)
    cfg = read_json(root / "batch-config.json")
    p = profile_for(root)
    timeout = p["timeouts"]["command_seconds"]
    guard_id = identity(root, cfg["guard_unit"], "FORMAL_REVIEW:" + cfg["tag"] + ":guard", timeout, PYTHON)
    write_json(root / "guard-identity.json", guard_id)
    verify_resources(root, guard_id, p["resources"]["sg_guard"], timeout)
    baseline_row = bird(root, timeout)
    record_bird_all(root, timeout, "bird-start.json")
    ufw_prepare(root, cfg, timeout)
    unit = cfg["sender_unit"]
    need(unit_show(root, unit, timeout)["LoadState"] == "not-found", "Sender unit collision")
    elapsed = time.monotonic() - cfg["created_monotonic"]
    remaining = int(cfg["lifetime_seconds"] - elapsed)
    need(remaining > p["timeouts"]["startup_total_seconds"], "batch lifetime too short")
    props = resource_properties(p["resources"]["sg_sender"]) + [
        "Description=FORMAL_REVIEW:" + cfg["tag"] + ":sender",
        "RuntimeMaxSec=" + str(cfg["lifetime_seconds"]), "RemainAfterExit=yes",
        "BindsTo=" + cfg["guard_unit"], "After=" + cfg["guard_unit"],
        "NoNewPrivileges=yes", "CapabilityBoundingSet=", "ProtectSystem=strict",
        "ReadWritePaths=" + str(root), "ProtectKernelTunables=yes", "ProtectKernelModules=yes",
        "ProtectControlGroups=yes", "RestrictAddressFamilies=AF_UNIX AF_INET",
        "UnsetEnvironment=TRANSFER_SECRET HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy",
        "StandardOutput=append:" + str(root / "sender.log"), "StandardError=inherit"]
    command(root, ["systemd-run", "--no-ask-password", "--service-type=exec", "--unit=" + unit]
            + ["--property=" + x for x in props]
            + [cfg["sender_binary"], "-file", str(root / "source.bin"), "-listen", SG + ":9000"], timeout)
    saved = identity(root, unit, "FORMAL_REVIEW:" + cfg["tag"] + ":sender", timeout, cfg["sender_binary"])
    write_json(root / "sender-identity.json", saved)
    verify_resources(root, saved, p["resources"]["sg_sender"], timeout)
    baseline = snapshot(saved["cgroup"])
    need(all(baseline["memory_events"][k] == 0 for k in ("oom", "oom_kill")), "startup OOM")
    write_json(root / "sender-counters-start.json", baseline)
    listener(root, saved, timeout)
    write_json(root / "batch-start.json",
               {"schema": "sg-batch-start-v1", "batch_id": cfg["tag"], "utc": utc(),
                "monotonic": time.monotonic(), "lifetime_seconds": cfg["lifetime_seconds"],
                "deadline_utc": datetime.datetime.fromtimestamp(
                    time.time() + max(0, cfg["lifetime_seconds"] - (time.monotonic() - cfg["created_monotonic"])),
                    datetime.timezone.utc).isoformat(),
                "clock": p["clock"], "bird_row": baseline_row, "resources": p["resources"],
                "fixture": cfg["fixture"], "profile_sha256": cfg["profile_sha256"],
                "guard_identity": read_json(root / "guard-identity.json"), "sender_identity": saved})
    last_good = {"utc": utc(), "monotonic": time.monotonic()}
    counts = {}
    last_wall, last_mono = time.time(), time.monotonic()
    deadline = cfg["created_monotonic"] + cfg["lifetime_seconds"]

    def on_signal(number, frame):
        raise StopBatch("manual_stop" if (root / "stop-requested.json").exists()
                        else "unexpected_guard_signal_" + str(number),
                        normal=(root / "stop-requested.json").exists())

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    abnormal, reason = False, "lifetime_expired"
    sample = baseline
    command = compact_readonly_command
    _common.command = compact_readonly_command
    try:
        while time.monotonic() < deadline:
            if (root / "stop-requested.json").exists():
                raise StopBatch("manual_stop", normal=True)
            assert_identity(root, saved, timeout)
            row = bird(root, timeout)
            need(row == baseline_row, "BGP state/session-since changed; STOP LOAD, NEVER RESTART BIRD")
            sample = snapshot(saved["cgroup"])
            now_wall, now_mono = time.time(), time.monotonic()
            need(now_mono - last_mono <= p["guard"]["max_sample_gap_seconds"], "guard sample gap")
            need(abs((now_wall - last_wall) - (now_mono - last_mono))
                 <= p["clock"]["uncertainty_seconds"], "clock step; uncertain interval")
            pressure_fault(sample, baseline, p["guard"], counts)
            listener(root, saved, timeout)
            append_json(root / "guard.jsonl", {"kind": "healthy", "utc": sample["utc"],
                        "bird_row": row, "mem_available_kib": sample["mem_available_kib"],
                        "psi_avg10": {scope: {family: {label: values["avg10"] for label, values in families.items()}
                         for family, families in sample[scope].items()} for scope in ("host_psi", "cgroup_psi")}})
            append_json(root / "guard-metrics.jsonl",
                        {"utc": sample["utc"], "monotonic": sample["monotonic"],
                         "cpu_stat": sample["cpu_stat"], "memory_events": sample["memory_events"],
                         "host_oom_kill": sample["host_oom_kill"]})
            last_good = {"utc": sample["utc"], "monotonic": sample["monotonic"]}
            last_wall, last_mono = now_wall, now_mono
            time.sleep(min(p["guard"]["poll_seconds"], max(0, deadline - time.monotonic())))
    except StopBatch as e:
        reason, abnormal = str(e), not e.normal
    except Exception as e:
        reason, abnormal = str(e), True
        write_json(root / "guard-anomaly.json",
                   {"utc": utc(), "reason": reason, "full_snapshot": sample,
                    "last_readonly_outputs": _LAST_READONLY_OUTPUTS})
        failure(root, "sg.guard", "BIRD/OOM/PSI/identity/clock observation", 20, reason)
    finally:
        command = _RAW_COMMAND
        _common.command = _RAW_COMMAND
        end_sample = None
        try:
            end_sample = snapshot(saved["cgroup"])
            write_json(root / "sender-counters-end.json", end_sample)
            write_json(root / "sender-throttle-delta.json", throttle_delta(baseline, end_sample))
        except Exception as e:
            abnormal = True
            reason += ";counter_end_unknown:" + str(e)
        write_json(root / "guard-stop.txt",
                   {"schema": "sg-guard-stop-v1", "utc": utc(), "monotonic": time.monotonic(),
                    "last_healthy_utc": last_good["utc"], "reason": reason, "abnormal": abnormal})
        stop_owned(root, saved, timeout)
    return 20 if abnormal else 0


def readonly_recovery_command(root, argv, timeout, check=True):
    """Allowlisted status probes only; no command/evidence log or host mutation."""
    allowed = ((argv[:3] == ["systemctl", "show", "--all"])
               or argv == ["ufw", "show", "added"]
               or argv == ["birdc", "show", "protocols", "upstream_v6"]
               or argv == ["ss", "-H", "-lntp", "( sport = :9000 )"])
    need(allowed and check is True, "manual precheck command outside read-only allowlist")
    positive(timeout, "manual precheck command timeout")
    clean = {key: value for key, value in os.environ.items()
             if not key.lower().endswith("_proxy") and key != "TRANSFER_SECRET"}
    result = subprocess.run(list(map(str, argv)), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=timeout, check=False, shell=False, env=clean)
    out, err = result.stdout.decode("utf-8", "strict"), result.stderr.decode("utf-8", "strict")
    need(result.returncode == 0, "manual read-only probe failed: " + str(result.returncode) + ":" + err)
    return result.returncode, out, err


def manual_finalize_ready(root, cfg, timeout):
    """Read-only host preconditions, including orphan stop-post child exclusion."""
    saved = read_json(root / "guard-identity.json")
    need(saved["unit"] == cfg["guard_unit"], "guard receipt/config mismatch")
    state = assert_identity(root, saved, timeout, active=False, runner=readonly_recovery_command)
    need(state["ActiveState"] in ("inactive", "failed") and state["MainPID"] == "0",
         "manual recovery requires inactive/failed guard")
    need(state["Result"] == "timeout", "manual recovery requires verified guard timeout result")
    group = Path("/sys/fs/cgroup") / saved["cgroup"].lstrip("/")
    need(not group.exists() or counter_rows(group / "cgroup.events").get("populated") == 0,
         "guard still has stop-post children; read-only recovery paused")
    sender_state = unit_show(root, cfg["sender_unit"], timeout, runner=readonly_recovery_command)
    if (root / "sender-identity.json").exists():
        sender = read_json(root / "sender-identity.json")
        need(sender["unit"] == cfg["sender_unit"], "sender receipt/config mismatch")
        if sender_state["LoadState"] != "not-found":
            sender_state = assert_identity(root, sender, timeout, active=False, runner=readonly_recovery_command)
            need(sender_state["ActiveState"] in ("inactive", "failed") and sender_state["MainPID"] == "0",
                 "manual recovery requires stopped Sender")
        group = Path("/sys/fs/cgroup") / sender["cgroup"].lstrip("/")
        need(not group.exists() or counter_rows(group / "cgroup.events").get("populated") == 0,
             "Sender cgroup still populated; read-only recovery paused")
    else:
        need(sender_state["LoadState"] == "not-found", "unregistered Sender; manual recovery paused")
    _, ports, _ = readonly_recovery_command(root, ["ss", "-H", "-lntp", "( sport = :9000 )"], timeout)
    need(not ports.strip(), "port9000 remains owned; no foreign process stop")
    ownership = read_json(root / "ufw-ownership.json")
    _, added, _ = readonly_recovery_command(root, ["ufw", "show", "added"], timeout)
    rules_sha = sha("/etc/ufw/user.rules")
    exact_line = ownership["exact_line"] if ownership["owned"] else ownership["reused"]
    exact_present = exact_line in added.splitlines()
    need(rules_sha == ownership["before_sha"], "manual recovery requires restored UFW baseline")
    if ownership["owned"]:
        need(not exact_present and ownership["comment"] not in added,
             "manual recovery is read-only; owned exact rule remains/changed")
    else:
        need(exact_present, "reused exact UFW rule changed; read-only recovery paused")
    _, bird_raw, _ = readonly_recovery_command(root, ["birdc", "show", "protocols", "upstream_v6"], timeout)
    rows = [line.strip() for line in bird_raw.splitlines() if line.startswith("upstream_v6 ")]
    need(len(rows) == 1 and "Established" in rows[0], "BIRD upstream_v6 not Established")
    start_receipt = read_json(root / "batch-start.json")
    need(rows[0] == start_receipt["bird_row"], "BIRD batch baseline changed")
    state["manual_precheck"] = {"sender": sender_state, "port9000": ports,
                                "exact_line": exact_line, "exact_present": exact_present,
                                "user_rules_sha256": rules_sha, "bird_row": rows[0]}
    return state


def recovered_guard_stop(root):
    """Keep original stop/healthy timestamps; never relabel the batch as healthy."""
    original = root / "guard-stop-before-recovery.json"
    current = root / "guard-stop.txt"
    if not original.exists():
        copy_private(current, original)
    old = read_json(original)
    now = read_json(current)
    original_sha = sha(original)
    need(now == old or (now.get("prior_guard_stop_sha256") == original_sha
                       and now.get("abnormal") is True
                       and now.get("reason") == "stop_post_timeout_recovered"),
         "guard stop changed during recovery")
    recovered = dict(old, abnormal=True, reason="stop_post_timeout_recovered",
                     manual_recovery_utc=utc(), prior_guard_stop_sha256=original_sha,
                     prior_reason=old["reason"], prior_abnormal=old["abnormal"])
    write_json(current, recovered, replace=True)
    return recovered


def finalize_manual(args):
    """Explicit future manual entry: host read-only, receipt writes only."""
    return finalize(args, manual=True)


def finalize(args, manual=False):
    """ExecStopPost: never stop its own running guard unit or mutate other rules."""
    root = private_dir(args.batch_dir)
    cfg = read_json(root / "batch-config.json")
    p = profile_for(root)
    timeout = p["timeouts"]["command_seconds"]
    need(not (root / "batch-end.json").exists(), "batch end already sealed; never overwrite")
    manual_state = manual_finalize_ready(root, cfg, timeout) if manual else None
    status = {"schema": "sg-batch-end-v1", "batch_id": cfg["tag"], "ended_utc": utc(),
              "service_result": os.environ.get("SERVICE_RESULT", "UNKNOWN"),
              "clock": p["clock"], "analysis_health": "UNKNOWN"}
    try:
        # ExecStopPost environment is not printed in full; only systemd result.
        if manual:
            state = manual_state
            status.update(service_result=state["Result"], abnormal=True,
                          reason="stop_post_timeout_recovered", recovery_mode="READ_ONLY_HOST",
                          manual_precheck=state["manual_precheck"])
        else:
            if (root / "guard-identity.json").exists():
                assert_identity(root, read_json(root / "guard-identity.json"), timeout, active=False)
            else:
                raise EvidenceError("guard identity missing")
            if (root / "sender-identity.json").exists():
                stop_owned(root, read_json(root / "sender-identity.json"), timeout)
            elif unit_show(root, cfg["sender_unit"], timeout)["LoadState"] != "not-found":
                raise EvidenceError("unregistered Sender unit; exact target needs manual review")
        _, ports, _ = command(root, ["ss", "-H", "-lntp", "( sport = :9000 )"], timeout)
        need(not ports.strip(), "port9000 remains owned; no foreign process stop")
        status["ufw"] = ufw_rollback(root, timeout, readonly=manual)
        status["bird_row"] = bird(root, timeout)
        if not (root / "bird-end.json").exists():
            record_bird_all(root, timeout, "bird-end.json")
        else:
            prior_bird = read_json(root / "bird-end.json")
            need(isinstance(prior_bird["raw"], str) and prior_bird["utc"], "bird end receipt invalid")
        if not (root / "guard-stop.txt").exists():
            write_json(root / "guard-stop.txt", {"schema": "sg-guard-stop-v1", "utc": utc(),
                       "last_healthy_utc": None, "abnormal": True,
                       "reason": "guard_early_death_or_missing_final_log"})
        stop = recovered_guard_stop(root) if manual else read_json(root / "guard-stop.txt")
        status["guard_stop"] = stop
        if (root / "batch-start.json").exists():
            start_receipt = read_json(root / "batch-start.json")
            need(status["bird_row"] == start_receipt["bird_row"], "BIRD batch baseline changed")
        need((root / "guard.jsonl").exists(), "guard log missing")
        status["guard_log_sha256"] = sha(root / "guard.jsonl")
        status["guard_metrics_sha256"] = sha(root / "guard-metrics.jsonl")
        status["guard_service_log_sha256"] = sha(root / "guard-service.log")
        status["sender_log_sha256"] = sha(root / "sender.log")
        status["throttle_delta_sha256"] = sha(root / "sender-throttle-delta.json")
        status["analysis_health"] = "NEEDS_INTERVAL_RECONCILIATION" if stop["abnormal"] else "BOUNDED_GUARD_COMPLETE"
        status["ended_utc"] = utc()
        write_json(root / "batch-end.json", status)
        return 0
    except Exception as e:
        import traceback
        status["reason"] = str(e)
        status["exception"] = {"utc": utc(), "exit_code": 20, "type": type(e).__name__,
                               "message": str(e), "traceback": traceback.format_exc()}
        failure(root, "sg.finalize", "own batch cleanup/receipt", 20, str(e))
        if manual:
            status["ended_utc"] = utc()
            write_json(root / ("manual-finalize-failure-" + uuid.uuid4().hex + ".json"), status)
            return 20
        if not (root / "guard-stop.txt").exists():
            write_json(root / "guard-stop.txt", {"schema": "sg-guard-stop-v1", "utc": utc(),
                       "last_healthy_utc": None, "abnormal": True, "reason": str(e)})
        status["ended_utc"] = utc()
        write_json(root / "batch-end.json", status)
        return 20


def stop(args):
    root = private_dir(args.batch_dir)
    if (root / "batch-end.json").exists():
        print("SG_BATCH_ALREADY_ENDED", root / "batch-end.json", sha(root / "batch-end.json"))
        return 0
    p = profile_for(root)
    timeout = p["timeouts"]["command_seconds"]
    saved = read_json(root / "guard-identity.json")
    assert_identity(root, saved, timeout)
    write_json(root / "stop-requested.json", {"utc": utc(), "reason": "operator_manual_batch_end"})
    # Graceful guard request preserves Sender end counters before dependency teardown.
    deadline = time.monotonic() + 2 * p["timeouts"]["teardown_seconds"]
    while time.monotonic() < deadline:
        if (root / "batch-end.json").exists():
            break
        time.sleep(min(p["guard"]["poll_seconds"], max(0, deadline - time.monotonic())))
    else:
        # systemctl stop waits for both stop and stop-post, each bounded by T.
        stop_owned(root, saved, 2 * p["timeouts"]["teardown_seconds"] + timeout)
    need((root / "batch-end.json").exists(), "ExecStopPost end receipt missing")
    print("SG_BATCH_END", root / "batch-end.json", sha(root / "batch-end.json"), flush=True)
    return 0


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="action", required=True)
    s = sub.add_parser("start")
    s.add_argument("--batch-dir", required=True)
    s.add_argument("--profile", required=True)
    s.add_argument("--fixture-receipt", required=True)
    s.add_argument("--sender", required=True)
    s.add_argument("--lifetime-seconds", type=int, required=True)
    s.add_argument("--ufw-reviewed-rules-sha256", required=True)
    s.add_argument("--ufw-source-restriction-reviewed", action="store_true")
    for action in ("guard", "finalize", "finalize-manual", "stop"):
        p = sub.add_parser(action)
        p.add_argument("--batch-dir", required=True)
    a = parser.parse_args()
    try:
        need(os.geteuid() == 0, "approved manual root only; no implicit sudo")
        return {"start": start, "guard": guard, "finalize": finalize, "finalize-manual": finalize_manual, "stop": stop}[a.action](a)
    except Exception as e:
        failure(getattr(a, "batch_dir", None) if Path(getattr(a, "batch_dir", "")).is_dir() else None,
                "sg." + a.action, "exact own batch operation", 20, str(e))
        return 20

if __name__ == "__main__":
    sys.exit(main())

