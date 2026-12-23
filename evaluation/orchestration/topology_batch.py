"""S2 supplement, CP1 topology (lock record 13.21-T): DC topology batch
controller / guard / finalizer. MANUAL ROOT INVOCATION ONLY. No SG batch is
involved; this replaces sg_batch.py for the topology kinds.

A topology batch owns, for its lifetime and nothing else:
  * three exact DC ufw rules, TCP only, source <CP2222> (a single address,
    i.e. /32) to <DC> ports 4222, 9000 and 9001, each with the batch tag as
    comment; /etc/ufw/user.rules must equal the reviewed baseline (only the
    53808 SSH rule) before the batch and again after it;
  * a guard unit (systemd transient, RuntimeMaxSec = lifetime) that checks
    the route to CP2222 and the three rules while the batch is open, and
    whose ExecStopPost (finalize) deletes exactly the three owned rules and
    verifies the baseline, also when the guard dies or times out.

Before any change, start verifies:
  * delivery (S2-SHA256SUMS), the profile, topology.json and its SHA-256;
  * ufw active with default deny (incoming) and user.rules = baseline;
  * the route criterion (`ip -4 route get <CP2222>`: mtu lock 1400, no via);
  * 4222, 9000, 9001 free on DC; the DC PKI certificates = topology.json;
  * CP2222 through the control channel (probe): controller, configuration,
    agent binary, certificates, clock synchronised, direct route to DC, no
    fl2cp units, and the memory criterion 4 x dc_agent.memory_max_bytes <=
    75 % of MemAvailable (topology_support.check_probe).

usage (DC, root):
  python3 topology_batch.py start --profile P --topology-config /root/capstone-demo/s2/topology/topology.json
         --ufw-reviewed-rules-sha256 SHA --lifetime-seconds N --batch-dir DIR
  python3 topology_batch.py stop --batch-dir DIR
  (guard and finalize are started by systemd only)
Receipt: DIR/batch-start.json (schema topology-batch-start-v1, batch ID
fl2tp...), passed to dc_single.py as --sg-start for the topology kinds.
"""
import argparse
import datetime
import json
import os
import re
import shlex
import signal
import sys
import time
import uuid
from pathlib import Path

from common import *  # noqa: F401,F403  need, sha, utc, command, identity, ... (frozen helpers)
import topology_support as T

SCRIPT = str(Path(__file__).resolve())
BASE = Path(__file__).resolve().parent
PYTHON = "/usr/bin/python3"
USER_RULES = "/etc/ufw/user.rules"
PROFILE_ROLES = ("dc_guard", "dc_agent", "sg_sender")
UFW_CHECK_SECONDS = 30


class StopBatch(Exception):
    def __init__(self, reason, normal):
        super().__init__(reason)
        self.normal = normal


def verify_delivery():
    import s2_support
    s2_support.verify_s2_delivery(BASE)


def profile_for(root):
    return load_profile(root / "profile.json", PROFILE_ROLES)


def copy_private(src, dst):
    import shutil
    need(not Path(dst).exists(), "copy must not overwrite evidence")
    shutil.copyfile(trusted_file(src), dst)
    os.chmod(dst, 0o600)
    need(sha(src) == sha(dst), "copy SHA mismatch")


def rule_tokens(line):
    row = shlex.split(line)
    if row and row[0] == "ufw":
        row = row[1:]
    if "comment" in row:
        row = row[:row.index("comment")]
    return [x[:-3] if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}/32", x) else x for x in row]


def rule_comment(line):
    row = shlex.split(line)
    return row[row.index("comment") + 1] if "comment" in row and row.index("comment") + 1 < len(row) else None


def own_rules(cfg):
    return [["allow", "in", "on", cfg["wan_interface"], "from", cfg["cp2_address"], "to", DC,
             "port", str(port), "proto", "tcp"] for port in T.PORTS]


def ufw_status(root, timeout):
    _, status, _ = command(root, ["ufw", "status", "verbose"], timeout)
    need("Status: active" in status, "ufw must already be active (never enabled by this tool)")
    need(re.search(r"^Default: deny \(incoming\)", status, re.M) is not None, "ufw default incoming policy must be deny")
    return status


def added_lines(root, timeout):
    _, out, _ = command(root, ["ufw", "show", "added"], timeout)
    return out, [l for l in out.splitlines() if l.startswith("ufw ")]


def route(root, cfg, timeout):
    _, out, _ = command(root, ["ip", "-4", "route", "get", cfg["cp2_address"]], timeout)
    facts = T.route_facts(out, cfg["cp2_address"])
    facts["raw"] = out
    return facts


def ports_free(root, timeout):
    for port in T.PORTS:
        _, out, _ = command(root, ["ss", "-H", "-lntp", "( sport = :" + str(port) + " )"], timeout)
        need(not out.strip(), "port " + str(port) + " already in use on DC")


def ufw_prepare(root, cfg, tag, timeout):
    ufw_status(root, timeout)
    before = sha(USER_RULES)
    need(before == cfg["ufw_baseline_sha256"], "ufw user.rules differ from the reviewed baseline")
    raw_before, lines_before = added_lines(root, timeout)
    write_json(root / "ufw-show-added-before.json", {"utc": utc(), "raw": raw_before, "user_rules_sha256": before})
    need(not any(tag in l for l in lines_before), "ufw comment collision")
    wanted = own_rules(cfg)
    need(not any(rule_tokens(l) in wanted for l in lines_before), "an equivalent rule already exists; stop for review")
    write_json(root / "ufw-intent.json", {"utc": utc(), "before_sha": before, "rules": wanted, "comment": tag})
    added = []
    try:
        for tokens in wanted:
            command(root, ["ufw"] + tokens + ["comment", tag], timeout)
            added.append(tokens)
        raw_after, lines_after = added_lines(root, timeout)
        new = [l for l in lines_after if l not in lines_before]
        need(len(new) == 3 and sorted(rule_tokens(l) for l in new) == sorted(wanted)
             and all(rule_comment(l) == tag for l in new), "the three exact ufw rules are not proven; rolling back")
        need([l for l in lines_after if l in lines_before] == lines_before, "other ufw rules changed while adding")
    except Exception:
        for tokens in added:  # undo only what this call added, exact tokens
            command(root, ["ufw", "--force", "delete"] + tokens, timeout, False)
        raise
    receipt = {"utc": utc(), "owned": True, "before_sha": before, "after_sha": sha(USER_RULES), "comment": tag,
               "rules": [{"tokens": rule_tokens(l), "exact_line": l} for l in new]}
    write_json(root / "ufw-show-added-after.json", {"utc": utc(), "raw": raw_after})
    write_json(root / "ufw-ownership.json", receipt)
    return receipt


def ufw_check(root, receipt, timeout):
    _, lines = added_lines(root, timeout)
    need(all(r["exact_line"] in lines for r in receipt["rules"]), "an owned ufw rule disappeared")
    need(sha(USER_RULES) == receipt["after_sha"], "ufw user.rules changed during the batch")


def ufw_rollback(root, timeout):
    """Delete exactly the owned rules (by their tokens) and verify the
    baseline. No guessing: if user.rules is neither the after-add nor the
    baseline state, nothing is deleted and the batch end records it."""
    path = root / "ufw-ownership.json"
    if not path.exists():
        need(not (root / "ufw-intent.json").exists() or sha(USER_RULES) == read_json(root / "ufw-intent.json")["before_sha"],
             "ufw intent without ownership receipt and baseline not restored; manual review")
        return "NO_MUTATION"
    r = read_json(path)
    current = sha(USER_RULES)
    if current == r["before_sha"]:
        _, lines = added_lines(root, timeout)
        need(not any(r["comment"] in l for l in lines), "baseline SHA but owned comment present; manual review")
        status = "OWN_RULES_ABSENT_VERIFIED"
    else:
        need(current == r["after_sha"], "ufw user.rules changed during the batch; owned rules kept for manual review")
        for rule in r["rules"]:
            command(root, ["ufw", "--force", "delete"] + rule["tokens"], timeout)
        _, lines = added_lines(root, timeout)
        need(not any(r["comment"] in l for l in lines), "owned ufw rule still present after delete")
        need(sha(USER_RULES) == r["before_sha"], "ufw rollback did not restore the baseline")
        status = "OWN_RULES_REMOVED"
    if not (root / "ufw-rollback.json").exists():
        write_json(root / "ufw-rollback.json", {"utc": utc(), "status": status, "restored_sha": r["before_sha"]})
    return status


def control_probe(root, cfg, timeout):
    return T.control(cfg, {"action": "probe"}, timeout, log_path=root / "control.jsonl")


def start(args):
    need(os.geteuid() == 0, "manual approved root invocation required; never sudo automatically")
    need(0 < args.lifetime_seconds <= 14400, "explicit lifetime must be 1..14400 seconds")
    need(re.fullmatch(r"[a-f0-9]{64}", args.ufw_reviewed_rules_sha256) is not None, "reviewed ufw SHA-256 required")
    verify_delivery()
    profile = load_profile(args.profile, PROFILE_ROLES)
    cfg = T.load_config(args.topology_config)
    need(args.ufw_reviewed_rules_sha256 == cfg["ufw_baseline_sha256"], "reviewed ufw SHA-256 differs from topology.json")
    root = new_dir(args.batch_dir)
    try:
        copy_private(args.profile, root / "profile.json")
        copy_private(args.topology_config, root / "topology.json")
        timeout = profile["timeouts"]["command_seconds"]
        ufw_status(root, timeout)
        need(sha(USER_RULES) == cfg["ufw_baseline_sha256"], "ufw user.rules differ from the reviewed baseline")
        facts = route(root, cfg, timeout)
        write_json(root / "route-start.json", facts)
        need(T.route_ok(facts), "route criterion failed: ip -4 route get <CP2222> needs mtu lock 1400 and no via")
        _, addr, _ = command(root, ["ip", "-4", "-json", "address", "show", "dev", cfg["wan_interface"]], timeout)
        need(any(a.get("local") == DC for row in json.loads(addr) for a in row.get("addr_info", [])),
             "wan_interface does not carry the DC address")
        ports_free(root, timeout)
        T.check_pki(cfg, sha)
        probe = control_probe(root, cfg, timeout)
        write_json(root / "cp2-probe-start.json", probe)
        verdict = T.check_probe(probe, cfg, profile, sha(BASE / "cp2_agents.py"))
        write_json(root / "cp2-probe-verdict.json", verdict)
        need(verdict["ok"], "CP2222 probe criteria failed: " + "; ".join(verdict["problems"]))
        tag = "fl2tp" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S") + uuid.uuid4().hex[:8]
        batch_cfg = {"schema": "topology-batch-config-v1", "tag": tag, "batch_dir": str(root), "created_utc": utc(),
                     "created_monotonic": time.monotonic(), "lifetime_seconds": args.lifetime_seconds,
                     "profile_sha256": sha(root / "profile.json"), "topology_config_sha256": sha(root / "topology.json"),
                     "cp2_probe_sha256": sha(root / "cp2-probe-start.json"), "route_start": facts["normalised"],
                     "guard_unit": tag + "-guard.service", "ufw_rules": own_rules(cfg)}
        write_json(root / "batch-config.json", batch_cfg)
        description = "FORMAL_REVIEW:" + tag + ":topologyguard"
        need(unit_show(root, batch_cfg["guard_unit"], timeout)["LoadState"] == "not-found", "guard name collision")
        props = resource_properties(profile["resources"]["dc_guard"], stop_seconds=profile["timeouts"]["teardown_seconds"]) + [
            "Description=" + description, "RuntimeMaxSec=" + str(args.lifetime_seconds), "RemainAfterExit=no",
            "NoNewPrivileges=yes", "ExecStopPost=" + PYTHON + " " + SCRIPT + " finalize --batch-dir " + str(root),
            "StandardOutput=append:" + str(root / "guard-service.log"), "StandardError=inherit"]
        command(root, ["systemd-run", "--no-ask-password", "--service-type=exec", "--unit=" + batch_cfg["guard_unit"]]
                + ["--property=" + x for x in props] + [PYTHON, SCRIPT, "guard", "--batch-dir", str(root)], timeout)
        end = time.monotonic() + profile["timeouts"]["startup_total_seconds"]
        while time.monotonic() < end:
            if (root / "batch-start.json").exists():
                print("TOPOLOGY_BATCH_READY", root, sha(root / "batch-start.json"), flush=True)
                return 0
            s = unit_show(root, batch_cfg["guard_unit"], timeout)
            need(s["ActiveState"] not in ("failed", "inactive"), "guard startup died (see batch-end.json)")
            time.sleep(profile["guard"]["poll_seconds"])
        if (root / "guard-identity.json").exists():
            stop_owned(root, read_json(root / "guard-identity.json"), 2 * profile["timeouts"]["teardown_seconds"] + timeout)
        raise EvidenceError("topology batch startup gate timeout; guard stopped or bounded; inspect receipts")
    except Exception as e:
        failure(root, "topology.start", "start bounded own topology batch", 2, str(e))
        return 2


def guard(args, sleep=time.sleep):
    root = private_dir(args.batch_dir)
    cfg = read_json(root / "batch-config.json")
    topo = T.check_config(read_json(root / "topology.json"))
    p = profile_for(root)
    timeout = p["timeouts"]["command_seconds"]
    guard_id = identity(root, cfg["guard_unit"], "FORMAL_REVIEW:" + cfg["tag"] + ":topologyguard", timeout, PYTHON)
    write_json(root / "guard-identity.json", guard_id)
    verify_resources(root, guard_id, p["resources"]["dc_guard"], timeout)
    receipt = ufw_prepare(root, topo, cfg["tag"], timeout)
    elapsed = time.monotonic() - cfg["created_monotonic"]
    write_json(root / "batch-start.json",
               {"schema": "topology-batch-start-v1", "batch_id": cfg["tag"], "utc": utc(), "monotonic": time.monotonic(),
                "lifetime_seconds": cfg["lifetime_seconds"],
                "deadline_utc": datetime.datetime.fromtimestamp(time.time() + max(0, cfg["lifetime_seconds"] - elapsed),
                                                               datetime.timezone.utc).isoformat(),
                "clock": p["clock"], "profile_sha256": cfg["profile_sha256"],
                "topology_config_sha256": cfg["topology_config_sha256"], "cp2_probe_sha256": cfg["cp2_probe_sha256"],
                "route_start": cfg["route_start"], "ufw_after_sha256": receipt["after_sha"],
                "ufw_baseline_sha256": receipt["before_sha"], "guard_identity": guard_id})
    deadline = cfg["created_monotonic"] + cfg["lifetime_seconds"]

    def on_signal(number, frame):
        normal = (root / "stop-requested.json").exists()
        raise StopBatch("manual_stop" if normal else "unexpected_guard_signal_" + str(number), normal)

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    abnormal, reason, last_good = False, "lifetime_expired", utc()
    last_ufw = 0.0
    try:
        while time.monotonic() < deadline:
            if (root / "stop-requested.json").exists():
                raise StopBatch("manual_stop", True)
            facts = route(root, topo, timeout)
            need(T.route_ok(facts) and facts["normalised"] == cfg["route_start"], "route to CP2222 changed during the batch")
            if time.monotonic() - last_ufw >= UFW_CHECK_SECONDS:
                ufw_check(root, receipt, timeout)
                last_ufw = time.monotonic()
            last_good = utc()
            append_json(root / "guard.jsonl", {"utc": last_good, "route_ok": True})
            sleep(min(p["guard"]["poll_seconds"], max(0, deadline - time.monotonic())))
    except StopBatch as e:
        reason, abnormal = str(e), not e.normal
    except Exception as e:
        reason, abnormal = str(e), True
        write_json(root / "guard-anomaly.json", {"utc": utc(), "reason": reason}, replace=True)
        failure(root, "topology.guard", "route/ufw observation", 20, reason)
    write_json(root / "guard-stop.txt", {"schema": "topology-guard-stop-v1", "utc": utc(), "last_healthy_utc": last_good,
                                         "reason": reason, "abnormal": abnormal})
    return 20 if abnormal else 0


def finalize(args):
    """ExecStopPost: delete exactly the owned rules, verify the baseline,
    seal batch-end.json. Never touches other rules or processes."""
    root = private_dir(args.batch_dir)
    cfg = read_json(root / "batch-config.json")
    p = profile_for(root)
    timeout = p["timeouts"]["command_seconds"]
    need(not (root / "batch-end.json").exists(), "batch end already sealed; never overwrite")
    status = {"schema": "topology-batch-end-v1", "batch_id": cfg["tag"], "ended_utc": utc(),
              "service_result": os.environ.get("SERVICE_RESULT", "UNKNOWN"), "clock": p["clock"], "analysis_health": "UNKNOWN"}
    errors = []
    try:
        status["ufw"] = ufw_rollback(root, timeout)
        status["ufw_user_rules_sha256"] = sha(USER_RULES)
    except Exception as e:
        errors.append("ufw: " + str(e))
    try:
        listeners = {}
        for port in T.PORTS:
            _, out, _ = command(root, ["ss", "-H", "-lntp", "( sport = :" + str(port) + " )"], timeout)
            listeners[str(port)] = out
        status["listeners_at_end"] = listeners
        if any(v.strip() for v in listeners.values()):
            errors.append("a topology port is still in use at batch end (a run may still be active)")
    except Exception as e:
        errors.append("listeners: " + str(e))
    try:
        topo = T.check_config(read_json(root / "topology.json"))
        facts = route(root, topo, timeout)
        write_json(root / "route-end.json", facts, replace=True)
        status["route_end_matches_start"] = T.route_ok(facts) and facts["normalised"] == cfg["route_start"]
    except Exception as e:
        errors.append("route: " + str(e))
    if not (root / "guard-stop.txt").exists():
        write_json(root / "guard-stop.txt", {"schema": "topology-guard-stop-v1", "utc": utc(), "last_healthy_utc": None,
                                             "abnormal": True, "reason": "guard_early_death_or_missing_final_log"})
    stop = read_json(root / "guard-stop.txt")
    status["guard_stop"] = stop
    for name in ("guard.jsonl", "guard-service.log", "ufw-ownership.json", "batch-start.json", "cp2-probe-start.json"):
        status[name.replace(".", "_").replace("-", "_") + "_sha256"] = sha(root / name) if (root / name).exists() else None
    status["errors"] = errors
    status["analysis_health"] = ("NEEDS_INTERVAL_RECONCILIATION" if stop["abnormal"] or errors else "BOUNDED_GUARD_COMPLETE")
    status["ended_utc"] = utc()
    write_json(root / "batch-end.json", status)
    if errors:
        failure(root, "topology.finalize", "own topology batch cleanup/receipt", 20, "; ".join(errors))
        return 20
    return 0


def stop(args):
    root = private_dir(args.batch_dir)
    if (root / "batch-end.json").exists():
        print("TOPOLOGY_BATCH_ALREADY_ENDED", root / "batch-end.json", sha(root / "batch-end.json"))
        return 0
    p = profile_for(root)
    timeout = p["timeouts"]["command_seconds"]
    saved = read_json(root / "guard-identity.json")
    assert_identity(root, saved, timeout)
    write_json(root / "stop-requested.json", {"utc": utc(), "reason": "operator_manual_batch_end"})
    deadline = time.monotonic() + 2 * p["timeouts"]["teardown_seconds"]
    while time.monotonic() < deadline and not (root / "batch-end.json").exists():
        time.sleep(p["guard"]["poll_seconds"])
    if not (root / "batch-end.json").exists():
        stop_owned(root, saved, 2 * p["timeouts"]["teardown_seconds"] + timeout)
    need((root / "batch-end.json").exists(), "ExecStopPost end receipt missing")
    end = read_json(root / "batch-end.json")
    print("TOPOLOGY_BATCH_END", root / "batch-end.json", sha(root / "batch-end.json"), end["analysis_health"],
          "ufw", end.get("ufw"), flush=True)
    return 0 if end["analysis_health"] == "BOUNDED_GUARD_COMPLETE" else 20


def main():
    p = argparse.ArgumentParser()
    s = p.add_subparsers(dest="action", required=True)
    a = s.add_parser("start")
    a.add_argument("--profile", required=True)
    a.add_argument("--topology-config", required=True)
    a.add_argument("--ufw-reviewed-rules-sha256", required=True)
    a.add_argument("--lifetime-seconds", type=int, required=True)
    a.add_argument("--batch-dir", required=True)
    for name in ("guard", "finalize", "stop"):
        s.add_parser(name).add_argument("--batch-dir", required=True)
    args = p.parse_args()
    try:
        need(os.geteuid() == 0, "manual approved root required")
        return {"start": start, "guard": guard, "finalize": finalize, "stop": stop}[args.action](args)
    except Exception as e:
        failure(None, "topology." + args.action, "topology batch interface", 2, str(e))
        return 2


if __name__ == "__main__":
    sys.exit(main())
