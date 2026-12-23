"""DC single-row launcher/executor/finalizer. No multi-run loop, no SSH."""
import argparse
import datetime
import fcntl
import json
import math
import os
import secrets
import shutil
import signal
import sys
import time
import traceback
import uuid
from collections import deque
from pathlib import Path
from dc_support import *

BASE = Path(__file__).resolve().parent
SCRIPT = str(BASE / "dc_single.py")
import s2_conditions  # noqa: E402  S2 (pre-registration S2 v0.3)
import s2_support  # noqa: E402
import s2_netem  # noqa: E402  S2 supplement (lock record 13.21)
import s2_supplement  # noqa: E402
import dc_support  # noqa: E402  the module itself, for topology_support.precreate_tls
import topology_support  # noqa: E402  S2 supplement CP1 topology (lock record 13.21-T)
ROLES = ("dc_guard", "dc_slice", "dc_prepare", "dc_nats", "dc_receiver", "dc_agent", "dc_coordinator")
# Roles that exit on their own when they finish (review A2: the STB stale-manifest
# prepare). Role names become unit names <tag>-<role>.service and must match
# common.unit_show's pattern: letters and digits only (pilot finding 2026-11-07,
# formerly "prepare_stale").
SHORT_LIVED_ROLES = ("prepare", "preparestale", "natsversion", "coordinator")


def copy_file(src, dst):
    need(not Path(dst).exists(), "copy would overwrite evidence")
    shutil.copyfile(trusted_file(src), dst)
    os.chmod(dst, 0o600)
    need(sha(src) == sha(dst), "evidence copy mismatch")


def slice_show(root, name, timeout):
    keys = ("Id", "LoadState", "ActiveState", "Description", "ControlGroup",
            "FragmentPath", "Transient", "SubState")
    _, out, _ = command(root, ["systemctl", "show", "--all", name]
                         + ["--property=" + x for x in keys], timeout)
    rows = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    need(set(keys) <= set(rows), "slice required property missing")
    return rows


def slice_is_free(state, cgroup_exists):
    # A nonexistent slice may be synthesized as loaded/inactive by systemd.
    return state["LoadState"] == "not-found" or (
        state["LoadState"] == "loaded" and state["ActiveState"] == "inactive"
        and state["ControlGroup"] == "" and state["FragmentPath"] == ""
        and state["Transient"] == "no" and not cgroup_exists)


def create_slice(root, req, p):
    name = req["slice"]
    timeout = p["timeouts"]["command_seconds"]
    state = slice_show(root, name, timeout)
    group = Path("/sys/fs/cgroup") / name
    cgroup_exists = group.exists()
    free = slice_is_free(state, cgroup_exists)
    write_json(root / "slice-precheck.json",
               {"utc": utc(), "unit": name, "properties": state,
                "cgroup_path": str(group), "cgroup_exists": cgroup_exists, "free": free})
    need(free, "slice name collision")
    r = p["resources"]["dc_slice"]
    description = "FORMAL_REVIEW:" + req["tag"] + ":slice"
    properties = [("Description", "s", description), ("CPUAccounting", "b", "true"),
                  ("MemoryAccounting", "b", "true"), ("TasksAccounting", "b", "true"),
                  ("CPUWeight", "t", str(r["cpu_weight"])),
                  ("CPUQuotaPerSecUSec", "t", str(r["cpu_percent"] * 10000)),
                  ("MemoryHigh", "t", str(r["memory_high_bytes"])),
                  ("MemoryMax", "t", str(r["memory_max_bytes"])),
                  ("MemorySwapMax", "t", "0"), ("TasksMax", "t", str(r["tasks_max"]))]
    flat = [value for triple in properties for value in triple]
    write_json(root / "slice-intent.json", {"unit": name, "description": description})
    command(root, ["busctl", "--system", "call", "org.freedesktop.systemd1",
                   "/org/freedesktop/systemd1", "org.freedesktop.systemd1.Manager",
                   "StartTransientUnit", "ssa(sv)a(sa(sv))", name, "fail", "10"] + flat + ["0"], timeout)
    s = slice_show(root, name, timeout)
    need(s["ActiveState"] == "active" and s["Description"] == description
         and s["Id"] == name and s["ControlGroup"] == "/" + name
         and s["Transient"] == "yes", "slice not owned/active")
    saved = {"unit": name, "description": description, "cgroup": s["ControlGroup"]}
    write_json(root / "slice-identity.json", saved)
    verify_resources(root, saved, r, timeout)
    baseline = snapshot(saved["cgroup"])
    need(all(baseline["memory_events"][k] == 0 for k in ("oom", "oom_kill")), "slice startup OOM")
    write_json(root / "slice-counters-start.json", baseline)
    return saved, baseline


def stop_slice(root, p):
    if not (root / "slice-identity.json").exists():
        need(not (root / "slice-intent.json").exists(), "unregistered slice; exact target paused")
        return
    saved = read_json(root / "slice-identity.json")
    timeout = p["timeouts"]["teardown_seconds"]
    state = slice_show(root, saved["unit"], timeout)
    group = Path("/sys/fs/cgroup") / saved["unit"]
    if slice_is_free(state, group.exists()):
        need(not group.exists() or counter_rows(group / "cgroup.events").get("populated") == 0,
             "unloaded slice still has live cgroup")
        return
    need(state["Transient"] == "yes", "slice identity changed: non-transient collision")
    need(state["Description"] == saved["description"]
         and saved["cgroup"] == "/" + saved["unit"]
         and state["ControlGroup"] in (saved["cgroup"], ""), "slice identity changed")
    need(not group.exists() or counter_rows(group / "cgroup.events").get("populated") == 0,
         "slice has live children; never stop foreign/unregistered processes")
    command(root, ["systemctl", "stop", saved["unit"]], timeout)
    need(not group.exists() or counter_rows(group / "cgroup.events").get("populated") == 0,
         "stopped slice still has live cgroup")


def update_mapping(root, req, data, outer):
    parent = private_dir(root.parent)
    fd = os.open(parent / "attempt-map.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        path = parent / "attempt-map.json"
        mapping = read_json(path) if path.exists() else {"schema": "formal-attempt-map-v1", "planned": {}}
        need(mapping.get("schema") == "formal-attempt-map-v1", "foreign attempt mapping rejected")
        row = mapping["planned"].setdefault(req["planned_run_id"], {"attempts": [], "selected_attempt": None})
        need(not any(x["run_id"] == req["run_id"] for x in row["attempts"]), "attempt already mapped")
        row["attempts"].append({"run_id": req["run_id"], "directory": str(root),
                                "outcome": data["outcome"], "run_json_sha256": sha(root / "run.json"),
                                "batch_validation": outer["batch_validation"],
                                "kind": req["kind"], "attempt": req["attempt"]})
        if data["outcome"] in ("PASS", "FAIL"):
            need(row["selected_attempt"] is None, "multiple valid attempts; stop for review")
            row["selected_attempt"] = req["run_id"]  # Provisional until batch validation.
        write_json(path, mapping, replace=path.exists())
    finally:
        os.close(fd)


def batch_stop(root, req, reason):
    write_json(root.parent / ("batch-stop-" + req["sg_batch_id"] + ".json"),
               {"utc": utc(), "batch_id": req["sg_batch_id"], "run_id": req["run_id"],
                "reason": reason, "action": "STOP_DC_BATCH_MANUAL_REVIEW"}, replace=True)


def invalidate_mapping(root, req, reason):
    parent = private_dir(root.parent)
    fd = os.open(parent / "attempt-map.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        path = parent / "attempt-map.json"
        if not path.exists():
            return
        mapping = read_json(path)
        need(mapping["schema"] == "formal-attempt-map-v1", "foreign attempt mapping")
        item = mapping["planned"].get(req["planned_run_id"])
        if item:
            for attempt in item["attempts"]:
                if attempt["run_id"] == req["run_id"]:
                    attempt.update(effective_outcome="INCOMPLETE", finalizer_reason=reason)
            if item["selected_attempt"] == req["run_id"]:
                item["invalidated_selected_attempt"] = item["selected_attempt"]
                item["selected_attempt"] = None
            write_json(path, mapping, replace=True)
    finally:
        os.close(fd)


def launcher(args):
    need(os.geteuid() == 0, "manual approved root only; never implicit sudo")
    # S2 copy: only the S2 kinds; the formal and S1 kinds run from code-v5.
    need(args.kind in s2_support.S2_KINDS + s2_supplement.KINDS + topology_support.KINDS,
         "this orchestration copy runs only S2 kinds")
    supplement = s2_supplement.is_supplement(args.kind)  # netem supplement, lock record 13.21
    topology = topology_support.is_topology(args.kind)  # CP1 topology supplement, lock record 13.21-T
    s2_support.verify_s2_delivery(BASE)
    locked = s2_support.load_locked(BASE)  # pinned by S2-SHA256SUMS (review A6)
    p = load_profile(args.profile, ROLES + (("sg_sender",) if topology else ()))
    need(p["approved_for"] == ("s2_pilot_candidate" if s2_supplement.is_pilot(args.kind) else "s2_frozen"),
         "collection kind/profile approval mismatch")
    s2_supplement.check_attempt_parent(args.attempt_parent, args.kind)
    if s2_supplement.is_pilot(args.kind):
        need(not args.plan and not args.planned_id, "S2 pilot does not read/write the S2 plan")
        if topology:  # pilots 63-68, registered in topology_support (pilots.csv unchanged)
            need(args.s2_pilot_class == topology_support.TOPOLOGY_PILOT_CLASS and args.s2_het_rate is None,
                 "topology pilots use pilot class " + topology_support.TOPOLOGY_PILOT_CLASS + " and no HET rate")
            row = topology_support.pilot_row(args.pilot_repetition, args.s2_pilot_index)
        else:
            row = s2_support.pilot_row(args.s2_pilot_class, args.pilot_repetition, args.s2_pilot_index, args.s2_het_rate)
    else:
        need(args.plan and args.plan_sha256 and args.planned_id, "reviewed single S2 plan row required")
        need(args.s2_het_rate is None, "the HET rate override is for calibration pilots only")
        need(locked.get("status") == "locked", "S2 lock appendix is not locked: plan rows cannot run")
        row = s2_conditions.validate_plan(args.plan, args.plan_sha256, args.planned_id)
    if topology:
        topology_support.allowed(row, args.kind)  # T01 and T02 only
        params = topology_support.load_parameters(BASE)  # pinned by S2-SHA256SUMS
        budget = topology_support.budget_seconds(params, p, args.kind)
    elif supplement:
        s2_supplement.allowed(row, args.kind)  # netem X32-X34 only; topology refused here
        params = s2_supplement.load_parameters(BASE)  # pinned by S2-SHA256SUMS
        budget = s2_supplement.budget_seconds(params, p, row, args.kind, args.s2_pilot_class)
    else:
        s2_support.phase_allowed(row)
    s2_support.het_allowed(row, locked)  # section 9 fallback: HET not executable
    if not supplement and not topology:
        budget = s2_support.budget_seconds(locked, p, row, args.kind, args.s2_pilot_class)
    fixture = read_json(args.dc_fixture)
    need(fixture["schema"] == "public-fixture-s2-v1" and fixture["host"] == "DC", "DC fixture receipt wrong")
    s2_support.check_fixture_receipt(fixture, s2_support.fixture_name(row))
    source = trusted_file(Path(args.dc_fixture).parent / "source.bin")
    need(sha(source) == fixture["source_sha256"], "DC fixture source mismatch")
    size = fixture["size_bytes"]
    need([(s["offset"], s["size"]) for s in fixture["samples"]] ==
         [(0, CHUNK_BYTES), (size // 2, CHUNK_BYTES), (size - CHUNK_BYTES, CHUNK_BYTES)], "fixture sample contract")
    stale_dir = ""
    if row["scenario"] in (s2_conditions.STC, s2_conditions.STB):
        need(args.dc_stale_fixture, "stale scenarios need --dc-stale-fixture (64 MiB v1)")
        stale = read_json(args.dc_stale_fixture)
        s2_support.check_fixture_receipt(stale, s2_support.STALE_FIXTURE)
        stale_dir = str(Path(args.dc_stale_fixture).parent)
        need(sha(trusted_file(Path(stale_dir) / "source.bin")) == stale["source_sha256"], "DC stale fixture source mismatch")
    with source.open("rb") as stream:
        for sample in fixture["samples"]:
            stream.seek(sample["offset"])
            need(hashlib.sha256(stream.read(sample["size"])).hexdigest() == sample["sha256"],
                 "DC fixture sample receipt mismatch")
    need(sha(trusted_file(args.sg_start)) == args.sg_start_sha256, "manual SG start receipt SHA mismatch")
    sg = read_json(args.sg_start)
    if topology:
        # --sg-start carries the topology batch receipt (topology_batch.py); no SG
        # batch and no SG fixture: the Sender runs on DC from this DC fixture.
        topo_cfg = topology_support.load_config()
        topology_support.check_batch_start(sg, sha(args.profile), sha(topology_support.CONFIG_PATH))
    else:
        need(sg["schema"] == "sg-batch-start-v1" and sg["fixture"]["source_sha256"] == fixture["source_sha256"]
             and sg["fixture"]["samples"] == fixture["samples"] and sg["profile_sha256"] == sha(args.profile),
             "SG/DC fixture or reviewed profile mismatch")
        need(re.fullmatch(r"fl2sg[A-Za-z0-9]+", sg["batch_id"]), "unsafe SG batch ID")
    remaining = (parse_utc(sg["deadline_utc"]) - parse_utc(utc())).total_seconds()
    uncertainty = p["clock"]["uncertainty_seconds"] + sg["clock"]["uncertainty_seconds"]
    total = p["timeouts"]["startup_total_seconds"] + budget + p["timeouts"]["teardown_seconds"]
    # RuntimeMax covers worker work/cleanup; stop and stop-post may each take T.
    need(remaining > total + 2 * p["timeouts"]["teardown_seconds"] + uncertainty,
         "SG remaining lifetime cannot contain this bounded run")
    package = canonical(args.package)
    build = trusted_file(package / "build-info.txt").read_text()
    sut = p["s2_sut"]
    need(sha(package / "build-info.txt") == sut["build_info_sha256"], "approved S2 build-info SHA mismatch")
    need(all(x in build.splitlines() for x in
             ("commit=" + sut["commit"], "goos=linux", "goarch=amd64", "goamd64=v1")), "S2 build-info mismatch")
    binaries = {k: s2_support.verify_s2_binary(package / "bin" / k, sut["binaries"][k])
                for k in ("sender", "agent", "coordinator", "receiver")}
    nats = trusted_file(args.nats_server)
    need(os.access(nats, os.X_OK) and sha(nats) == NATS_SHA and args.nats_sha256 == NATS_SHA,
         "NATS binary approval SHA mismatch")
    config = ""
    if row["scheduler_config"]:
        config = str(trusted_file(canonical(args.frozen_source) / row["scheduler_config"]))
        need(sha(config) == row["scheduler_config_sha256"], "frozen config raw SHA mismatch")
    parent = private_dir(args.attempt_parent)
    need(not (parent / ("batch-stop-" + sg["batch_id"] + ".json")).exists(),
         "batch STOP marker present; manual review and a new SG batch required")
    lock_fd = os.open(parent / (row["run_id"] + ".lock"),
                      os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        prior = []
        for path in parent.iterdir():  # Resume inspection only, never executes other rows.
            if path.is_dir() and path.name in (row["run_id"],) or (
                    path.is_dir() and re.fullmatch(re.escape(row["run_id"]) + r"-retry[1-9]\d*", path.name)):
                private_dir(path)
                if (path / "run.json").exists():
                    raw = read_json(path / "run.json")
                    outer = read_json(path / "orchestration.json") if (path / "orchestration.json").exists() else {}
                    if raw["outcome"] in ("PASS", "FAIL") and outer.get("effective_outcome") != "INCOMPLETE":
                        print("SKIP_EXISTING_PASS_OR_FAIL", path, "batch_validation", outer.get("batch_validation"))
                        return 0
                prior.append(path)
        need(not prior or args.retry_approval, "INCOMPLETE retry needs explicit manual approval input")
        attempt = 0 if not prior else max([0] + [
            int(x.name.rsplit("-retry", 1)[1]) for x in prior if "-retry" in x.name]) + 1
        run_id = row["run_id"] + ("-retry" + str(attempt) if attempt else "")
        root = new_dir(parent / run_id)
        copy_file(args.profile, root / "profile.json")
        copy_file(args.sg_start, root / "sg-batch-start.json")
        tag = "fl2dc" + uuid.uuid4().hex
        specs = s2_support.agents(row, root, Path(stale_dir) if stale_dir else None, locked, args.s2_het_rate)
        request = {"schema": "dc-single-request-v1", "kind": args.kind, "row": row,
                   "s2": {"agents": specs, "stale_dir": stale_dir, "het_rate_override": args.s2_het_rate,
                          "het_rate_bytes_per_second": s2_support.het_rate_of(specs),
                          "locked_parameters_sha256": sha(BASE / s2_support.LOCKED_PARAMETERS),
                          "pilot_class": args.s2_pilot_class or "", "pilot_index": args.s2_pilot_index or 0,
                          "manifest": s2_support.manifest_expectation(row), "sut": sut},
                   "planned_run_id": row["run_id"], "run_id": run_id, "attempt": attempt,
                   "retry_approval": args.retry_approval or "", "run_dir": str(root), "tag": tag,
                   "slice": tag + ".slice", "executor": tag + "-executor.service",
                   "budget_seconds": budget, "total_bound_seconds": math.ceil(total),
                   "created_utc": utc(), "fixture": fixture, "config_absolute": config,
                   "binaries": binaries, "nats_binary": str(nats), "nats_sha256": args.nats_sha256,
                   "plan_sha256": args.plan_sha256 or "", "profile_sha256": sha(args.profile),
                   "source_artifact_purpose": next((x for x in build.splitlines() if x.startswith("purpose=")), "UNKNOWN"),
                   "sg_batch_id": sg["batch_id"], "sg_start_sha256": args.sg_start_sha256,
                   "clock": p["clock"], "freeze": sut["commit"], "analysis_commit": p["s2_analysis_commit"],
                   "design_sha256": "759ae766d84bf14d2eaa528a2e5d4f4755e909d205a6b7977c6b4f3a974cd01e"}
        if supplement:  # formal request.json unchanged; supplement adds one key
            request["supplement"] = {
                "netem_profile": row["budget_class"], "netem": s2_netem.PROFILES[row["budget_class"]],
                "parameters_sha256": sha(BASE / s2_supplement.PARAMETERS),
                "watchdog_seconds": s2_supplement.watchdog_seconds(math.ceil(total), p["timeouts"]["teardown_seconds"])}
        if topology:  # formal request.json unchanged; topology adds one key
            request["topology"] = {
                "config": topo_cfg, "config_sha256": sha(topology_support.CONFIG_PATH),
                "parameters_sha256": sha(BASE / topology_support.PARAMETERS),
                "controller_sha256": sha(BASE / "cp2_agents.py"),
                "batch_cp2_probe_sha256": sg["cp2_probe_sha256"]}
        write_json(root / "request.json", request)
        # Section 11 disk gate (review A14): below 4 GiB free the attempt is
        # sealed INCOMPLETE with a batch STOP marker, before any payload copy.
        disk_ok, free = s2_support.disk_free_ok(parent)
        if not disk_ok:
            gated = Executor(root)
            gated.data["incomplete_reason"] = f"disk_gate: less than 4 GiB free under {parent} ({free} bytes)"
            failure(root, "dc.launcher", "section 11 disk gate", 20, gated.data["incomplete_reason"])
            gated.outer["cleanup_complete"] = True
            gated.seal()
            batch_stop(root, request, gated.data["incomplete_reason"])
            write_json(root / "finalized.json", {"utc": utc(), "run_json_sha256": sha(root / "run.json"),
                                              "outcome": "INCOMPLETE", "effective_outcome": "INCOMPLETE",
                                              "analysis_eligible": False})
            print("SINGLE_ROW_RESULT", run_id, "INCOMPLETE", "DISK_GATE_BATCH_STOP")
            return 20
        copy_file(source, root / "source.bin")
        timeout = p["timeouts"]["command_seconds"]
        need(unit_show(root, request["executor"], timeout)["LoadState"] == "not-found", "executor name collision")
        props = resource_properties(p["resources"]["dc_guard"],
                                    stop_seconds=p["timeouts"]["teardown_seconds"]) + [
            "Description=FORMAL_REVIEW:" + tag + ":executor", "RemainAfterExit=no",
            "RuntimeMaxSec=" + str(request["total_bound_seconds"]), "NoNewPrivileges=yes",
            "ExecStopPost=/usr/bin/python3 " + SCRIPT + " finalize --run-dir " + str(root),
            "StandardOutput=append:" + str(root / "executor.log"), "StandardError=inherit"]
        command(root, ["systemd-run", "--no-ask-password", "--service-type=exec",
                       "--unit=" + request["executor"]] + ["--property=" + x for x in props]
                + ["/usr/bin/python3", SCRIPT, "worker", "--run-dir", str(root)], timeout)
        deadline = time.monotonic() + total + 2 * p["timeouts"]["teardown_seconds"]
        while time.monotonic() < deadline:
            if (root / "finalized.json").exists():
                data = read_json(root / "run.json")
                validate_run_json(data)
                outer = read_json(root / "orchestration.json")
                print("SINGLE_ROW_RESULT", data["run_id"], data["outcome"], "SG_BATCH_VALIDATION_PENDING")
                return 0 if outer["effective_outcome"] in ("PASS", "FAIL") else 20
            time.sleep(p["guard"]["poll_seconds"])
        failure(root, "dc.launcher", "single-row final evidence wait", 20, "finalizer deadline/missing evidence")
        return 20
    finally:
        os.close(lock_fd)


class Executor:
    def __init__(self, root):
        self.root = private_dir(root)
        self.req = read_json(root / "request.json")
        self.p = load_profile(root / "profile.json", ROLES + (
            ("sg_sender",) if topology_support.is_topology(self.req["kind"]) else ()))
        self.timeout = self.p["timeouts"]["command_seconds"]
        self.registry, self.baselines, self.counts = {}, {}, {}
        self.role_logs = {}
        self.started_mono = time.monotonic()
        self.startup_deadline = self.started_mono + self.p["timeouts"]["startup_total_seconds"]
        self.last_mono, self.last_wall = time.monotonic(), time.time()
        self.data = {k: "" for k in RUN_KEYS}
        row = self.req["row"]
        self.data.update(run_id=self.req["run_id"], outcome="INCOMPLETE",
                         incomplete_reason="harness_failure: executor not complete", failure_reason="",
                         source_sha256=self.req["fixture"]["source_sha256"], received_sha256="",
                         received_matches_source=None, mode=row["mode"], scenario=row["scenario"],
                         variant=row["variant"], repetition=row["repetition"], seed=row["seed"],
                         budget_seconds=self.req["budget_seconds"], scheduler_config=row["scheduler_config"],
                         transport="jetstream", startup="gate", gate_passed_utc="", coordinator_started_utc="",
                         coordinator_exit_code=-1, file_size_mb=int(row["file_mib"]), chunk_size_kb=int(row["chunk_kib"]),
                         ground_truth={a: truth for a, truth, _ in self.req["s2"]["agents"]}, fault=None)
        self.outer = {"schema": "dc-orchestration-v1", "planned_run_id": self.req["planned_run_id"],
                      "attempt": self.req["attempt"], "run_id": self.req["run_id"], "kind": self.req["kind"],
                      "batch_id": self.req["sg_batch_id"], "start_utc": utc(), "end_utc": None,
                      "batch_validation": "PENDING", "analysis_eligible": False,
                      "effective_outcome": None, "profile_sha256": self.req["profile_sha256"],
                      "config_raw_sha256": row["scheduler_config_sha256"],
                      "design_sha256": self.req["design_sha256"], "clock": self.req["clock"],
                      "candidate_dut": None, "cleanup_complete": False,
                      "possible_dut_crash": False,
                      # run.json keeps the exact formal fields; the S2 run parameters the
                      # analysis checks live here and in request.json (review A6).
                      "s2_het_rate_bytes_per_second": self.req["s2"].get("het_rate_bytes_per_second"),
                      "s2_locked_parameters_sha256": self.req["s2"].get("locked_parameters_sha256")}
        write_json(root / "orchestration.json", self.outer)

    def launch(self, role, argv, resource_role, logname):
        unit = self.req["tag"] + "-" + role + ".service"
        description = "FORMAL_REVIEW:" + self.req["tag"] + ":" + role
        payload = {"role": role, "argv": argv, "binary_sha256": sha(argv[0])}
        write_json(self.root / ("payload-" + role + ".json"), payload)
        append_json(self.root / "units-intent.jsonl", {"role": role, "unit": unit, "description": description})
        need(unit_show(self.root, unit, self.timeout)["LoadState"] == "not-found", "role name collision")
        props = resource_properties(self.p["resources"][resource_role]) + [
            "Description=" + description, "RemainAfterExit=yes",
            "RuntimeMaxSec=" + str(self.req["total_bound_seconds"]),
            "BindsTo=" + self.req["executor"], "After=" + self.req["executor"],
            "NoNewPrivileges=yes", "CapabilityBoundingSet=", "ProtectSystem=strict",
            "ReadWritePaths=" + str(self.root), "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes", "ProtectControlGroups=yes",
            "RestrictAddressFamilies=AF_UNIX AF_INET",
            "StandardOutput=append:" + str(self.root / logname), "StandardError=inherit",
            "UnsetEnvironment=TRANSFER_SECRET HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy"]
        command(self.root, ["systemd-run", "--no-ask-password", "--service-type=exec",
                           "--slice=" + self.req["slice"], "--unit=" + unit]
                + ["--property=" + x for x in props]
                + ["/usr/bin/python3", str(BASE / "bound_exec.py"), "--run-dir", str(self.root), "--role", role],
                self.timeout)
        saved = identity(self.root, unit, description, self.timeout, "/usr/bin/python3")
        need(saved["cgroup"] == "/" + self.req["slice"] + "/" + unit, "role outside owned slice")
        verify_resources(self.root, saved, self.p["resources"][resource_role], self.timeout)
        self.registry[role] = saved
        self.role_logs[role] = logname
        append_json(self.root / "units.jsonl", {"role": role, "identity": saved})
        baseline = snapshot(saved["cgroup"])
        need(all(baseline["memory_events"][k] == 0 for k in ("oom", "oom_kill")), "role startup OOM")
        self.baselines[role] = baseline
        write_json(self.root / ("counters-start-" + role + ".json"), baseline)
        write_json(self.root / ("release-" + role + ".json"),
                   {"utc": utc(), "pid": saved["pid"], "proc_start_ticks": saved["proc_start_ticks"],
                    "payload_sha256": sha(self.root / ("payload-" + role + ".json"))})
        return saved

    def record_role_exit(self, role, saved, state):
        record = {"utc": utc(), "role": role, "identity": saved,
                  "log_tail": {"status": "PENDING", "requested_lines": 50},
                  "systemd_result": {"status": "PENDING"}, "errors": []}
        self.outer["possible_dut_crash"] = True
        self.outer["manual_review_required"] = True
        self.outer.setdefault("role_exit_evidence", []).append(record)
        # Persist the suspicion before extraction; PENDING never means success.
        write_json(self.root / "orchestration.json", self.outer, replace=True)
        try:
            result = state["Result"]
            need(isinstance(result, str) and bool(result), "systemd Result missing/empty")
            record["systemd_result"] = {"status": "CAPTURED", "Result": result, "show": state}
        except Exception as e:
            detail = {"utc": utc(), "operation": "systemd Result extraction", "exit_code": 20,
                      "exception_type": type(e).__name__, "exception": str(e),
                      "traceback": traceback.format_exc()}
            record["systemd_result"] = {"status": "EXTRACTION_FAILED", "error": detail}
            record["errors"].append(detail)
        try:
            source = self.root / self.role_logs[role]
            tail_path = self.root / ("role-exit-" + role + "-last50.log")
            with trusted_file(source).open("rb") as handle:
                lines = list(deque(handle, maxlen=50))
            tail = b"".join(lines)
            with tail_path.open("xb") as handle:
                os.chmod(tail_path, 0o600)
                handle.write(tail)
                handle.flush()
                os.fsync(handle.fileno())
            need(tail_path.read_bytes() == tail, "role log tail readback mismatch")
            record["log_tail"] = {"status": "CAPTURED", "source": str(source),
                                  "path": str(tail_path), "requested_lines": 50,
                                  "captured_lines": len(lines), "sha256": sha(tail_path)}
        except Exception as e:
            detail = {"utc": utc(), "operation": "role last 50 log lines extraction", "exit_code": 20,
                      "exception_type": type(e).__name__, "exception": str(e),
                      "traceback": traceback.format_exc()}
            record["log_tail"] = {"status": "EXTRACTION_FAILED", "requested_lines": 50, "error": detail}
            record["errors"].append(detail)
        record["evidence_status"] = "EXTRACTION_FAILED" if record["errors"] else "CAPTURED"
        write_json(self.root / "orchestration.json", self.outer, replace=True)
        for detail in record["errors"]:
            failure(self.root, "dc.observe." + role, detail["operation"], detail["exit_code"],
                    detail["exception_type"] + ":" + detail["exception"] + "\n" + detail["traceback"])

    def observe(self):
        now_mono, now_wall = time.monotonic(), time.time()
        need(now_mono - self.last_mono <= self.p["guard"]["max_sample_gap_seconds"], "DC guard observation gap")
        need(abs((now_wall - self.last_wall) - (now_mono - self.last_mono))
             <= self.p["clock"]["uncertainty_seconds"], "DC clock step")
        sample = snapshot(self.slice["cgroup"])
        append_json(self.root / "dc-guard.jsonl", {"role": "slice", "sample": sample})
        pressure_fault(sample, self.slice_baseline, self.p["guard"], self.counts.setdefault("slice", {}))
        for role, saved in self.registry.items():
            s = assert_identity(self.root, saved, self.timeout, active=False)
            if s["MainPID"] == "0":
                if role in SHORT_LIVED_ROLES:
                    continue
                self.record_role_exit(role, saved, s)
                raise EvidenceError("infrastructure: required role exited: " + role + ":" + s["Result"])
            try:
                assert_identity(self.root, saved, self.timeout)
                row = snapshot(saved["cgroup"])
            except (OSError, EvidenceError):
                # fix3: a short-lived role may exit between the systemctl read above and the
                # /proc or cgroup read. Re-query the same unit; an exact-identity normal exit
                # (MainPID 0) is skipped as in the branch above. Anything else still stops.
                if role not in SHORT_LIVED_ROLES:
                    raise
                again = assert_identity(self.root, saved, self.timeout, active=False)
                if again["MainPID"] != "0":
                    raise
                append_json(self.root / "dc-guard.jsonl", {"role": role, "observe_race": "exited_between_reads",
                                                            "utc": utc()})
                continue
            append_json(self.root / "dc-guard.jsonl", {"role": role, "sample": row})
            pressure_fault(row, self.baselines[role], self.p["guard"], self.counts.setdefault(role, {}))
        if getattr(self, "memory", None) is not None:  # S2 supplement only: evidence, never raises
            self.memory.sample_all(self.registry, self.slice)
        self.last_mono, self.last_wall = now_mono, now_wall

    def gate(self, name, test):
        deadline = min(self.startup_deadline, time.monotonic() + 30)
        while True:
            self.observe()
            if test(deadline):
                need(time.monotonic() <= deadline, "startup gate finished after deadline: " + name)
                append_json(self.root / "gates.jsonl", {"gate": name, "utc": utc(), "success": True})
                return
            need(time.monotonic() < deadline, "startup timeout: " + name)
            time.sleep(min(self.p["guard"]["poll_seconds"], max(0, deadline-time.monotonic())))

    def port_ready(self, role, port):
        saved = self.registry[role]
        assert_identity(self.root, saved, self.timeout)
        _, out, _ = command(self.root, ["ss", "-H", "-lntp", "( sport = :" + str(port) + " )"], self.timeout)
        lines = out.splitlines()
        if not lines:
            return False
        fields = lines[0].split()
        if len(lines) == 1 and len(fields) >= 4 and fields[3] == "127.0.0.1:" + str(port) and "users:(" not in lines[0]:
            # S2 (review 2026-11-09): ss -p reads the process table before the socket
            # dump, so a socket opened in between is listed without users:(...). Not
            # ready yet; poll again (the gate deadline still bounds it, fail-closed).
            return False
        need(len(lines) == 1 and "127.0.0.1:" + str(port) in lines[0]
             and re.search(r"\bpid=" + str(saved["pid"]) + r",", lines[0]), "foreign/nonloopback listener")
        expected = self.req["nats_binary"] if role == "nats" else self.req["binaries"]["receiver"]
        need(os.readlink("/proc/" + str(saved["pid"]) + "/exe") == str(Path(expected).resolve()),
             "listener process executable mismatch")
        return True

    def coordinator_args(self, prepare=False):
        row = self.req["row"]
        s2 = s2_support.coordinator_args(row, [a for a, _, _ in self.req["s2"]["agents"]])
        args = [self.req["binaries"]["coordinator"], "-file", str(self.root / "source.bin"),
                "-secret-file", str(self.root / "secret.txt"), "-chunk-size", s2["chunk_size"],
                "-manifest-version", "2", "-mode", row["mode"],
                "-initial-agent-wait", "30s", "-jetstream"]
        if self.req["config_absolute"]:
            args += ["-scheduler-config", self.req["config_absolute"]]
        if prepare:
            # The Coordinator validates -mode and -round-robin-agents before it
            # prepares the manifest (pilot finding 2026-11-07), so the round-robin
            # modes get the same fixed Agent order as the run. The manifest itself
            # does not depend on either flag.
            return args + s2["mode_args"] + ["-prepare-only", "-manifest-out", str(self.root / "manifest.json")]
        return args + ["-manifest", str(self.root / "manifest.json"), "-sender", "http://" + SG + ":9000",
                       "-receiver", "http://127.0.0.1:9001", "-nats", "nats://127.0.0.1:4222",
                       "-timeout", s2["timeout"],
                       "-max-attempts", "8", "-tick", "250ms",
                       "-checkpoint", str(self.root / "checkpoint.json"),
                       "-event-log", str(self.root / "events.jsonl")] + s2["extra"]

    def run(self):
        guard_id = identity(self.root, self.req["executor"], "FORMAL_REVIEW:" + self.req["tag"] + ":executor",
                            self.timeout, "/usr/bin/python3")
        write_json(self.root / "executor-identity.json", guard_id)
        verify_resources(self.root, guard_id, self.p["resources"]["dc_guard"], self.timeout)
        # Again after the payload copy, counting the copy back (review G4); failure -> INCOMPLETE + batch STOP.
        source = self.root / "source.bin"
        s2_support.disk_gate(self.root, source.stat().st_size if source.exists() else 0)
        self.slice, self.slice_baseline = create_slice(self.root, self.req, self.p)
        if s2_supplement.is_supplement(self.req["kind"]):
            self.memory = s2_supplement.MemoryPeaks()  # per-role memory peak (lock record 13.21), evidence only
        if topology_support.is_topology(self.req["kind"]):
            return self.run_topology()  # CP1 topology (lock record 13.21-T); the formal path below is unchanged
        _, route, _ = command(self.root, ["ip", "-4", "-json", "route", "get", SG], self.timeout)
        routes = json.loads(route)
        need(len(routes) == 1 and routes[0].get("prefsrc") == DC, "DC WAN source route not verified")
        for port in (4222, 9001):
            _, out, _ = command(self.root, ["ss", "-H", "-lntp", "( sport = :" + str(port) + " )"], self.timeout)
            need(not out.strip(), "port owned by other process before launch")
        with (self.root / "secret.txt").open("x", encoding="ascii") as f:
            os.chmod(self.root / "secret.txt", 0o600)
            f.write("TEMPORARY_PUBLIC_TEST_ONLY_" + secrets.token_hex(32) + "\n")
        prepare = self.launch("prepare", self.coordinator_args(True), "dc_prepare", "prepare.log")
        def prepared(deadline):
            s = assert_identity(self.root, prepare, self.timeout, active=False)
            if s["MainPID"] != "0":
                return False
            need(s["ExecMainCode"] == "1" and s["ExecMainStatus"] == "0", "prepare failed")
            m = read_json(self.root / "manifest.json")
            want = self.req["s2"]["manifest"]
            need(m["format_version"] == 2 and m["total_file_size"] == want["total_file_size"]
                 and m["chunk_size"] == want["chunk_size"] and m["total_chunks"] == want["total_chunks"], "manifest fields mismatch")
            return True
        self.gate("prepare", prepared)
        if self.req["row"]["scenario"] == s2_conditions.STB:
            stale_prepare = self.launch("preparestale", s2_support.stale_prepare_args(
                self.req["binaries"]["coordinator"], self.root, Path(self.req["s2"]["stale_dir"])), "dc_prepare", "prepare-stale.log")
            def stale_prepared(deadline):
                st = assert_identity(self.root, stale_prepare, self.timeout, active=False)
                if st["MainPID"] != "0":
                    return False
                need(st["ExecMainCode"] == "1" and st["ExecMainStatus"] == "0", "stale manifest prepare failed")
                old = read_json(self.root / "manifest-v1.json")
                need(old["file_version"] == s2_support.STALE_FILE_VERSION and old["session_id"] != read_json(self.root / "manifest.json")["session_id"],
                     "stale manifest must be an older version with its own session")
                return True
            self.gate("prepare_stale", stale_prepared)  # gate label only (gates.jsonl), not a unit name
        version = self.launch("natsversion", [self.req["nats_binary"], "-v"], "dc_nats", "nats-version.log")
        def version_ready(deadline):
            s = assert_identity(self.root, version, self.timeout, active=False)
            if s["MainPID"] != "0":
                return False
            need(s["ExecMainCode"] == "1" and s["ExecMainStatus"] == "0", "NATS version probe failed")
            raw = (self.root / "nats-version.log").read_text(encoding="utf-8")
            match = re.fullmatch(r"nats-server:\s+(v\d+\.\d+\.\d+)\s*", raw)
            need(match is not None and match.group(1) == "v2.14.2", "NATS exact version mismatch")
            write_json(self.root / "nats-version.json", {"raw": raw, "parsed_version": match.group(1),
                                                       "binary_sha256": self.req["nats_sha256"]})
            return True
        self.gate("nats_version", version_ready)
        need(sha(self.req["nats_binary"]) == NATS_SHA, "NATS binary changed before server launch")
        store = self.root / "nats-data"
        need(not store.exists(), "fresh JS store already exists")
        store.mkdir(mode=0o700)
        self.launch("nats", [self.req["nats_binary"], "-a", "127.0.0.1", "-p", "4222",
                            "-js", "-sd", str(store)], "dc_nats", "nats.log")
        self.gate("nats_listener", lambda d: self.port_ready("nats", 4222))
        precreate(self.root, min(self.startup_deadline, time.monotonic() + 30))
        append_json(self.root / "gates.jsonl", {"gate": "stream", "utc": utc(), "success": True})
        self.launch("receiver", [self.req["binaries"]["receiver"], "-out", str(self.root / "received.bin"),
                    "-manifest", str(self.root / "manifest.json"), "-secret-file", str(self.root / "secret.txt"),
                    "-listen", "127.0.0.1:9001", "-ledger", str(self.root / "received.bin.ledger.json")]
                    + s2_support.receiver_extra(self.req["row"]),
                    "dc_receiver", "receiver.log")
        self.gate("receiver", lambda d: self.port_ready("receiver", 9001) and
                  http_get("127.0.0.1", 9001, "/health", 3, d) == b"ok\n")
        probe_sg(self.root, self.req["fixture"], min(self.startup_deadline, time.monotonic() + 30))
        append_json(self.root / "gates.jsonl", {"gate": "sg_http_fixture", "utc": utc(), "success": True})
        if s2_netem.profile_of(self.req["row"]):
            # S2 supplement (lock record 13.21): DC-ingress netem for SG:9000, GRO off,
            # applied after the fixture probe and before the first Agent.
            need(s2_supplement.is_supplement(self.req["kind"]) and "supplement" in self.req, "netem row outside the supplement kinds")
            self.observe()
            self.netem = s2_netem.Netem(
                self.root, self.req["row"]["budget_class"], SG, DC, self.req["fixture"]["size_bytes"], self.req["tag"],
                self.req["supplement"]["watchdog_seconds"], BASE,
                run=lambda argv, check: command(self.root, argv, self.timeout, check),
                write=lambda path, data, replace: write_json(path, data, replace=replace), tick=self.observe)
            self.netem.apply()
            append_json(self.root / "gates.jsonl", {"gate": "netem_applied", "utc": utc(), "success": True,
                                                    "profile": self.req["row"]["budget_class"]})
        specs = [tuple(x) for x in self.req["s2"]["agents"]]
        # D1 anchor is taken BEFORE first agent unit/process launch, never at gate pass.
        anchor = datetime.datetime.now(datetime.timezone.utc)
        schedule = s2_support.fault_schedule(self.req["row"])
        self.data["fault"] = (fault_at(self.req["row"]["scenario"], self.req["row"]["seed"], anchor, schedule)
                              if s2_support.has_fault_window(self.req["row"]["scenario"]) else None)
        write_json(self.root / "fault-anchor.json", {"utc": anchor.isoformat(), "monotonic": time.monotonic()})
        for index, (agent_id, truth, extras) in enumerate(specs):
            argv = [self.req["binaries"]["agent"], "-id", agent_id, "-nats", "nats://127.0.0.1:4222",
                    "-jetstream", "-workers", "2", "-seed", str(self.req["row"]["seed"] + index + 1),
                    "-instance-lock-dir", str(self.root / "agent-locks"),
                    "-ground-truth", truth.replace("_", "-")] + extras
            fault = self.data["fault"]
            if fault and agent_id in fault["affected_agents"]:
                argv += ["-fault-window-start", fault["start_utc"],
                         "-fault-window-duration", str(fault["duration_ms"]) + "ms", "-fault-window-drop-rate", "1"]
            self.launch("a" + str(index), argv, "dc_agent", "agent-" + agent_id + ".log")
        def all_agents(deadline):
            for index, (agent_id, _, _) in enumerate(specs):
                saved = self.registry["a" + str(index)]
                assert_identity(self.root, saved, self.timeout)
                path = self.root / ("agent-" + agent_id + ".log")
                if not path.exists() or "agent " + agent_id + " listening on targeted=" not in path.read_text(errors="strict"):
                    return False
                need(os.readlink("/proc/" + str(saved["pid"]) + "/exe") == self.req["binaries"]["agent"],
                     "agent executable not frozen image")
            return True
        self.gate("four_agent_listening_identity", all_agents)
        self.data["gate_passed_utc"] = utc()
        if schedule == "s1":
            # D9/S1: coordinator starts at a fixed offset from the anchor, independent of start-up speed.
            wait = (parse_utc(self.data["fault"]["coordinator_scheduled_utc"]) -
                    datetime.datetime.now(datetime.timezone.utc)).total_seconds()
            need(wait > 0.2, "harness_failure: gate passed after the scheduled coordinator start")
            append_json(self.root / "gates.jsonl", {"gate": "s1_scheduled_wait", "utc": utc(),
                        "wait_seconds": round(wait, 3), "success": True})
            time.sleep(wait)
        # Recheck all four current identities immediately before coordinator launch.
        need(all_agents(time.monotonic() + 30), "agent gate lost before coordinator")
        self.data["coordinator_started_utc"] = utc()
        coordinator = self.launch("coordinator", self.coordinator_args(), "dc_coordinator", "coordinator.log")
        deadline = parse_utc(self.data["coordinator_started_utc"]).timestamp() + self.data["budget_seconds"]
        mono_deadline = time.monotonic() + max(0, deadline-time.time())
        while True:
            self.observe()
            state = assert_identity(self.root, coordinator, self.timeout, active=False)
            if state["MainPID"] == "0":
                need(state["ExecMainCode"].isdigit() and state["ExecMainStatus"].isdigit(), "unknown coordinator exit format")
                self.data["coordinator_exit_code"] = (int(state["ExecMainStatus"]) if state["ExecMainCode"] == "1"
                                                     else 128 + int(state["ExecMainStatus"]))
                break
            log = self.root / "coordinator.log"
            if log.exists() and "no initial agent heartbeat received within" in log.read_text(errors="replace"):
                raise EvidenceError("harness_failure: coordinator initial heartbeat startup timeout")
            if time.monotonic() >= mono_deadline:
                write_json(self.root / "coordinator-budget-stop.json",
                           {"utc": utc(), "budget_seconds": self.data["budget_seconds"], "identity": coordinator})
                stop_owned(self.root, coordinator, self.p["timeouts"]["teardown_seconds"])
                self.data["coordinator_exit_code"] = 124
                break
            time.sleep(min(self.p["guard"]["poll_seconds"], max(0, mono_deadline-time.monotonic())))
        self.data["outcome"], self.data["incomplete_reason"] = "FAIL", ""
        self.outer["candidate_dut"] = {"coordinator_exit_code": self.data["coordinator_exit_code"]}

    # ---------------------------------------------------------------- CP1 topology (lock record 13.21-T)
    # Used only by the topology kinds. Kept out of run() so the formal argv
    # templates (s2_argv_check.Templates parses Executor.run) and the formal
    # behaviour stay unchanged.

    def topology_route(self, name):
        cfg = self.req["topology"]["config"]
        _, out, _ = command(self.root, ["ip", "-4", "route", "get", cfg["cp2_address"]], self.timeout)
        facts = topology_support.route_facts(out, cfg["cp2_address"])
        write_json(self.root / ("route-" + name + ".json"),
                   {"utc": utc(), "raw": out, "facts": facts, "ok": topology_support.route_ok(facts)})
        return facts

    def topology_listener(self, role, port):
        saved = self.registry[role]
        assert_identity(self.root, saved, self.timeout)
        _, out, _ = command(self.root, ["ss", "-H", "-lntp", "( sport = :" + str(port) + " )"], self.timeout)
        if not topology_support.listener_ready_topology(out, port, saved["pid"]):
            return False
        expected = {"nats": self.req["nats_binary"], "receiver": self.req["binaries"]["receiver"],
                    "sender": self.req["binaries"]["sender"]}[role]
        need(os.readlink("/proc/" + str(saved["pid"]) + "/exe") == str(Path(expected).resolve()),
             "listener process executable mismatch")
        return True

    def cp2(self, request):
        return topology_support.control(self.req["topology"]["config"], request,
                                        topology_support.control_timeout(request["action"], self.p),
                                        log_path=self.root / "cp2-control.jsonl")

    def topology_remote_check(self):
        """Every 5 s while the Coordinator runs: the four CP2222 Agents are the
        started units, alive, with the frozen image; otherwise "required role
        exited", as for a DC role."""
        status = self.cp2(dict(topology_support.run_ident(self.req), action="status"))
        keep = ("role", "agent_id", "same_unit", "alive", "exe_ok", "active_state", "result", "memory_current")
        brief = {"utc": utc(), "guard_active": status["guard_active"],
                 "agents": [{k: a.get(k) for k in keep} for a in status["agents"]]}
        append_json(self.root / "cp2-status.jsonl", brief)
        dead = [a for a in status["agents"] if not (a["same_unit"] and a["alive"] and a["exe_ok"])]
        if dead or not status["guard_active"]:
            self.outer["possible_dut_crash"] = True
            self.outer["manual_review_required"] = True
            self.outer.setdefault("role_exit_evidence", []).append(dict(brief, host="CP2222"))
            write_json(self.root / "orchestration.json", self.outer, replace=True)
            raise EvidenceError("infrastructure: required role exited: cp2:" +
                                (",".join(a["role"] + ":" + str(a["result"]) for a in dead) or "guard"))

    def run_topology(self):
        """Sender, Coordinator, Receiver and NATS on DC; the four Agents on
        CP2222 via the forced-command control channel (cp2_agents.py)."""
        T = topology_support
        import cp2_agents  # the DC delivery copy; its SHA-256 must equal the CP2222 controller's
        self.memory = s2_supplement.MemoryPeaks()  # evidence only (Sender included), as in the netem supplement
        self.topology_state = {"route_before": None, "probe_verdict": None}
        topo = self.req["topology"]
        cfg = T.check_config(topo["config"])
        need(sha(T.CONFIG_PATH) == topo["config_sha256"], "topology.json changed after the launch")
        need(sha(BASE / "cp2_agents.py") == topo["controller_sha256"], "CP2222 controller copy changed after the launch")
        pki = T.check_pki(cfg, sha)
        row = self.req["row"]
        need(not s2_support.has_fault_window(row["scenario"]), "topology rows have no fault window")
        before = self.topology_route("before")
        self.topology_state["route_before"] = before
        need(T.route_ok(before), "topology route criterion failed before the run (mtu lock 1400, no via)")
        for port in T.PORTS:
            _, out, _ = command(self.root, ["ss", "-H", "-lntp", "( sport = :" + str(port) + " )"], self.timeout)
            need(not out.strip(), "port owned by other process before launch")
        with (self.root / "secret.txt").open("x", encoding="ascii") as f:
            os.chmod(self.root / "secret.txt", 0o600)
            f.write("TEMPORARY_PUBLIC_TEST_ONLY_" + secrets.token_hex(32) + "\n")
        # prepare and the NATS version probe exactly as in run().
        prepare = self.launch("prepare", self.coordinator_args(True), "dc_prepare", "prepare.log")
        def prepared(deadline):
            s = assert_identity(self.root, prepare, self.timeout, active=False)
            if s["MainPID"] != "0":
                return False
            need(s["ExecMainCode"] == "1" and s["ExecMainStatus"] == "0", "prepare failed")
            m = read_json(self.root / "manifest.json")
            want = self.req["s2"]["manifest"]
            need(m["format_version"] == 2 and m["total_file_size"] == want["total_file_size"]
                 and m["chunk_size"] == want["chunk_size"] and m["total_chunks"] == want["total_chunks"], "manifest fields mismatch")
            return True
        self.gate("prepare", prepared)
        version = self.launch("natsversion", [self.req["nats_binary"], "-v"], "dc_nats", "nats-version.log")
        def version_ready(deadline):
            s = assert_identity(self.root, version, self.timeout, active=False)
            if s["MainPID"] != "0":
                return False
            need(s["ExecMainCode"] == "1" and s["ExecMainStatus"] == "0", "NATS version probe failed")
            raw = (self.root / "nats-version.log").read_text(encoding="utf-8")
            match = re.fullmatch(r"nats-server:\s+(v\d+\.\d+\.\d+)\s*", raw)
            need(match is not None and match.group(1) == "v2.14.2", "NATS exact version mismatch")
            write_json(self.root / "nats-version.json", {"raw": raw, "parsed_version": match.group(1),
                                                       "binary_sha256": self.req["nats_sha256"]})
            return True
        self.gate("nats_version", version_ready)
        need(sha(self.req["nats_binary"]) == NATS_SHA, "NATS binary changed before server launch")
        store = self.root / "nats-data"
        need(not store.exists(), "fresh JS store already exists")
        store.mkdir(mode=0o700)
        conf = self.root / "nats.conf"
        with conf.open("x", encoding="utf-8") as f:  # TLS + verify_and_map; no password or token
            os.chmod(conf, 0o600)
            f.write(T.nats_config(store, pki))
        self.launch("nats", [self.req["nats_binary"], "-c", str(conf)], "dc_nats", "nats.log")
        self.gate("nats_listener", lambda d: self.topology_listener("nats", 4222))
        T.precreate_tls(self.root, min(self.startup_deadline, time.monotonic() + 30), pki, dc_support, write_json)
        append_json(self.root / "gates.jsonl", {"gate": "stream", "utc": utc(), "success": True, "transport": "tls"})
        self.launch("receiver", [self.req["binaries"]["receiver"], "-out", str(self.root / "received.bin"),
                    "-manifest", str(self.root / "manifest.json"), "-secret-file", str(self.root / "secret.txt"),
                    "-listen", DC + ":9001", "-ledger", str(self.root / "received.bin.ledger.json")]
                    + s2_support.receiver_extra(row), "dc_receiver", "receiver.log")
        self.gate("receiver", lambda d: self.topology_listener("receiver", 9001) and
                  http_get(DC, 9001, "/health", 3, d) == b"ok\n")
        self.launch("sender", [self.req["binaries"]["sender"], "-file", str(self.root / "source.bin"),
                               "-listen", DC + ":9000"], "sg_sender", "sender.log")
        self.gate("sender", lambda d: self.topology_listener("sender", 9000))
        T.probe_sender(self.root, self.req["fixture"], min(self.startup_deadline, time.monotonic() + 30), http_get, write_json)
        append_json(self.root / "gates.jsonl", {"gate": "dc_sender_http_fixture", "utc": utc(), "success": True})
        # CP2222: installation and host criteria (incl. clock and memory), then the four Agents.
        self.observe()
        probe = self.cp2({"action": "probe"})
        write_json(self.root / "cp2-probe.json", probe)
        verdict = T.check_probe(probe, cfg, self.p, topo["controller_sha256"])
        write_json(self.root / "cp2-probe-verdict.json", verdict)
        self.topology_state["probe_verdict"] = verdict
        need(verdict["ok"], "CP2222 probe criteria failed: " + "; ".join(verdict["problems"]))
        expected = T.expected_remote_argv(cp2_agents, probe["config"], self.req)
        T.check_agent_tails(self.req["s2"]["agents"], expected)
        anchor = datetime.datetime.now(datetime.timezone.utc)
        self.data["fault"] = None
        write_json(self.root / "fault-anchor.json", {"utc": anchor.isoformat(), "monotonic": time.monotonic()})
        start = T.start_request(self.req)
        write_json(self.root / "cp2-start.json", {"utc": utc(), "request": start})  # the finalizer stops by this
        self.observe()
        started = self.cp2(start)
        write_json(self.root / "cp2-start-result.json", started)
        need([a["argv"] for a in started["units"]["agents"]] == expected, "CP2222 Agent argv differs from the expected template")
        agent_ids = [a for a, _, _ in self.req["s2"]["agents"]]
        def all_agents(deadline):
            status = self.cp2(dict(T.run_ident(self.req), action="status"))
            agents = status["agents"]
            need([a["agent_id"] for a in agents] == agent_ids, "CP2222 status lists other Agents")
            need(status["guard_active"] and all(a["same_unit"] and a["alive"] and a["exe_ok"] for a in agents),
                 "CP2222 Agent not alive with the frozen image")
            return all(a["listening"] for a in agents)
        self.gate("four_remote_agents_listening_identity", all_agents)
        self.data["gate_passed_utc"] = utc()
        need(all_agents(time.monotonic() + 30), "agent gate lost before coordinator")
        self.data["coordinator_started_utc"] = utc()
        coordinator = self.launch("coordinator", T.coordinator_args(self.coordinator_args(), pki), "dc_coordinator", "coordinator.log")
        deadline = parse_utc(self.data["coordinator_started_utc"]).timestamp() + self.data["budget_seconds"]
        mono_deadline = time.monotonic() + max(0, deadline-time.time())
        last_remote = time.monotonic()
        while True:
            self.observe()
            state = assert_identity(self.root, coordinator, self.timeout, active=False)
            if state["MainPID"] == "0":
                need(state["ExecMainCode"].isdigit() and state["ExecMainStatus"].isdigit(), "unknown coordinator exit format")
                self.data["coordinator_exit_code"] = (int(state["ExecMainStatus"]) if state["ExecMainCode"] == "1"
                                                     else 128 + int(state["ExecMainStatus"]))
                break
            log = self.root / "coordinator.log"
            if log.exists() and "no initial agent heartbeat received within" in log.read_text(errors="replace"):
                raise EvidenceError("harness_failure: coordinator initial heartbeat startup timeout")
            if time.monotonic() >= mono_deadline:
                write_json(self.root / "coordinator-budget-stop.json",
                           {"utc": utc(), "budget_seconds": self.data["budget_seconds"], "identity": coordinator})
                stop_owned(self.root, coordinator, self.p["timeouts"]["teardown_seconds"])
                self.data["coordinator_exit_code"] = 124
                break
            if time.monotonic() - last_remote >= T.REMOTE_STATUS_SECONDS:
                self.topology_remote_check()
                last_remote = time.monotonic()
            time.sleep(min(self.p["guard"]["poll_seconds"], max(0, mono_deadline-time.monotonic())))
        self.data["outcome"], self.data["incomplete_reason"] = "FAIL", ""
        self.outer["candidate_dut"] = {"coordinator_exit_code": self.data["coordinator_exit_code"]}

    def topology_teardown(self, errors):
        """cleanup(), topology kinds, before the DC roles stop: stop the CP2222
        Agents (a failure is a teardown failure), then collect their evidence
        (logs, stopped.json, memory-peak.json) into <run>/cp2/."""
        if not (self.root / "cp2-start.json").exists():
            return None
        try:
            stopped = self.cp2(dict(topology_support.run_ident(self.req), action="stop"))
            write_json(self.root / "cp2-stopped.json", {"utc": utc(), "by": "executor_cleanup", "result": stopped})
        except Exception as e:
            errors.append("cp2:stop:" + str(e))
            failure(self.root, "dc.cleanup.cp2", "CP2222 Agent stop", 20, str(e))
        try:
            result = self.cp2(dict(topology_support.run_ident(self.req), action="collect"))
            return topology_support.extract_collect(result, self.root / "cp2", write_json)
        except Exception as e:  # missing evidence fails the validity criterion below
            failure(self.root, "dc.cleanup.cp2", "CP2222 evidence collect", 20, str(e))
            return None

    def topology_validity(self, collected):
        """After every role stopped: the topology validity criteria (route
        before/after, NATS permission violations, CP2222 probe, CP2222
        evidence); any failure makes the run INCOMPLETE (harness)."""
        state = getattr(self, "topology_state", None) or {"route_before": None, "probe_verdict": None}
        after = None
        try:
            if state["route_before"] is not None:
                after = self.topology_route("after")
        except Exception as e:
            failure(self.root, "dc.cleanup.topology", "route after the run", 20, str(e))
        log = self.root / "nats.log"
        text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
        record = topology_support.validity_record(state["route_before"], after, text, state["probe_verdict"], collected)
        write_json(self.root / "topology-validity.json", record)
        self.outer["topology_validity_effective"] = record["effective"]
        if not record["effective"]:
            self.data["outcome"] = "INCOMPLETE"
            self.data["incomplete_reason"] += ";harness_failure: topology validity: " + ",".join(
                k for k, ok in record["criteria"].items() if not ok)

    def cleanup(self):
        errors = []
        # CP1 topology only (13.21-T): CP2222 Agents first. Read defensively so the
        # formal and netem cleanup need nothing beyond what they used before.
        topology = topology_support.is_topology((getattr(self, "req", None) or {}).get("kind"))
        collected = self.topology_teardown(errors) if topology else None
        # Reverse launch order over every registered role (review A3: a4-a7 for
        # G07, preparestale for STB): coordinator, agents, receiver, nats, ...
        memory = getattr(self, "memory", None)
        memory_show = lambda unit: command(self.root, ["systemctl", "show", "--property=MemoryPeak", "--value", unit],
                                           self.timeout, False)[1]
        for role in reversed(list(self.registry)):
            saved = self.registry[role]
            if memory is not None:  # S2 supplement only: before the unit stops; evidence, never raises
                memory.final(role, saved.get("cgroup"), saved.get("unit"), memory_show)
            try:
                if role not in SHORT_LIVED_ROLES:
                    end = snapshot(saved["cgroup"])
                    write_json(self.root / ("counters-end-" + role + ".json"), end)
                    write_json(self.root / ("throttle-delta-" + role + ".json"),
                               throttle_delta(self.baselines[role], end))
            except Exception as e:
                errors.append(role + ":" + str(e))
                failure(self.root, "dc.cleanup." + role, "owned role end counter", 20, str(e))
            try:
                stop_owned(self.root, saved, self.p["timeouts"]["teardown_seconds"])
            except Exception as e:
                errors.append(role + ":stop:" + str(e))
                failure(self.root, "dc.cleanup." + role, "exact owned role stop", 20, str(e))
        if hasattr(self, "slice") and memory is not None:
            memory.final("slice", self.slice.get("cgroup"), self.slice.get("unit"), memory_show)
        if memory is not None:
            try:
                write_json(self.root / "memory-peak.json", memory.result())
            except Exception as e:  # evidence only: never changes outcome or cleanup_complete
                try:
                    failure(self.root, "dc.cleanup.memory", "memory peak evidence", 20, str(e))
                except Exception:
                    pass  # the slice stop and the netem clear below must still run
        if hasattr(self, "slice"):
            try:
                end = snapshot(self.slice["cgroup"])
                write_json(self.root / "slice-throttle-delta.json", throttle_delta(self.slice_baseline, end))
                stop_slice(self.root, self.p)
            except Exception as e:
                errors.append("slice:" + str(e))
                failure(self.root, "dc.cleanup.slice", "empty owned slice stop", 20, str(e))
        for port in (topology_support.PORTS if topology else (4222, 9001)):
            try:
                _, out, _ = command(self.root, ["ss", "-H", "-lntp", "( sport = :" + str(port) + " )"], self.timeout)
                need(not out.strip(), "listener remains; exact target needs review")
            except Exception as e:
                errors.append("listener:" + str(e))
        if topology:
            try:
                self.topology_validity(collected)
            except Exception as e:
                errors.append("topology_validity:" + str(e))
                failure(self.root, "dc.cleanup.topology", "topology validity record", 20, str(e))
        netem = getattr(self, "netem", None)
        if netem is not None and netem.receipt.exists():
            # S2 supplement: exact clear and GRO restore (a clear failure is a teardown
            # failure); a failed validity criterion makes the run INCOMPLETE.
            try:
                if netem.applied:
                    self.outer["s2_netem"] = netem.finish()
                else:
                    s2_netem.clear(netem.receipt, netem.run, netem.write, by="executor_cleanup")
                    netem.stop_watchdog()
            except s2_netem.NetemInvalid as e:
                self.data["outcome"] = "INCOMPLETE"
                self.data["incomplete_reason"] += ";harness_failure:" + str(e)
                failure(self.root, "dc.cleanup.netem", "netem validity", 20, str(e))
            except Exception as e:
                errors.append("netem:" + str(e))
                failure(self.root, "dc.cleanup.netem", "exact netem clear and GRO restore", 20, str(e))
        if errors:
            self.data["outcome"] = "INCOMPLETE"
            self.data["incomplete_reason"] += ";teardown_failure:" + ";".join(errors)
        self.outer["cleanup_complete"] = not errors

    def seal(self):
        try:
            received = self.root / "received.bin"
            if received.exists():
                self.data["received_sha256"] = sha(received)
                self.data["received_matches_source"] = self.data["received_sha256"] == self.data["source_sha256"]
            if self.data["outcome"] == "FAIL":
                if self.data["coordinator_exit_code"] == 0 and self.data["received_matches_source"] is True:
                    self.data["outcome"] = "PASS"
                else:
                    self.data["failure_reason"] = classify(self.root, self.data["coordinator_exit_code"],
                                                          self.data["received_matches_source"])
            if self.data["outcome"] in ("PASS", "FAIL"):
                need((self.root / "events.jsonl").exists(), "events missing")
                for line in (self.root / "events.jsonl").read_text(encoding="utf-8").splitlines():
                    json.loads(line)  # Do not fabricate/repair native Go events.
        except Exception as e:
            self.data["outcome"], self.data["failure_reason"] = "INCOMPLETE", ""
            self.data["incomplete_reason"] += ";evidence_write_failure:" + str(e)
            failure(self.root, "dc.seal", "native evidence parse/SHA/classification", 20, str(e))
        validate_run_json(self.data)
        write_json(self.root / "run.json", self.data)
        need(read_json(self.root / "run.json") == self.data, "run.json readback failed")
        # S2 disk budget (pre-registration section 11, review A13): a payload is
        # deleted only when run.json on disk holds its matching SHA-256; the
        # JetStream store goes too. Errors are recorded, never raised here.
        deletion = s2_support.delete_payloads(self.root, self.root / "run.json")
        self.outer["payloads_deleted_after_sha"] = deletion["deleted"]
        self.outer["payloads_kept"] = deletion["kept"]
        self.outer.update(end_utc=utc(), effective_outcome=self.data["outcome"],
                          analysis_eligible=False, batch_validation="PENDING",
                          raw_run_json_sha256=sha(self.root / "run.json"))
        write_json(self.root / "orchestration.json", self.outer, replace=True)
        update_mapping(self.root, self.req, self.data, self.outer)


def worker(args):
    executor = Executor(private_dir(args.run_dir))
    def stop_signal(number, frame):
        raise EvidenceError("infrastructure: executor interrupted " + str(number))
    signal.signal(signal.SIGTERM, stop_signal)
    signal.signal(signal.SIGINT, stop_signal)
    try:
        executor.run()
    except Exception as e:
        executor.data["outcome"] = "INCOMPLETE"
        executor.data["incomplete_reason"] = "harness_failure:" + str(e)
        failure(executor.root, "dc.worker", "single reviewed run", 20, str(e))
    finally:
        executor.cleanup()
        executor.seal()
        if executor.data["outcome"] == "INCOMPLETE":
            batch_stop(executor.root, executor.req, executor.data["incomplete_reason"])
    return 0 if executor.data["outcome"] in ("PASS", "FAIL") else 20


def finalize(args):
    """Independent ExecStopPost; never silently accept premature executor death."""
    root = private_dir(args.run_dir)
    req = read_json(root / "request.json")
    p = load_profile(root / "profile.json", ROLES)
    need(not (root / "finalized.json").exists(), "finalizer already sealed")
    topology = topology_support.is_topology(req["kind"])
    errors, registered = [], []
    identity_ok = False
    try:
        assert_identity(root, read_json(root / "executor-identity.json"),
                        p["timeouts"]["command_seconds"], active=False)
        identity_ok = True
    except Exception as e:
        errors.append("executor identity unknown/changed:" + str(e))
    if (root / "units.jsonl").exists():
        registered = [json.loads(x) for x in (root / "units.jsonl").read_text().splitlines()]
    if (root / "units-intent.jsonl").exists():
        intents = [json.loads(x) for x in (root / "units-intent.jsonl").read_text().splitlines()]
        known = {x["unit"] for x in (r["identity"] for r in registered)}
        for intent in intents:
            if intent["unit"] not in known:
                errors.append("unregistered unit exact target paused:" + intent["unit"])
    if identity_ok:
        for row in reversed(registered):
            try:
                stop_owned(root, row["identity"], p["timeouts"]["teardown_seconds"])
            except Exception as e:
                errors.append(row["role"] + ":" + str(e))
        try:
            stop_slice(root, p)
        except Exception as e:
            errors.append("slice:" + str(e))
        for port in (topology_support.PORTS if topology else (4222, 9001)):
            try:
                _, out, _ = command(root, ["ss", "-H", "-lntp", "( sport = :" + str(port) + " )"],
                                    p["timeouts"]["command_seconds"])
                need(not out.strip(), "listener remains; exact target paused")
            except Exception as e:
                errors.append("listener:" + str(e))
    if (root / "netem-ownership.json").exists() and not (root / "netem-cleared.json").exists():
        # S2 supplement: the executor died before its netem clear; the same exact
        # clear and GRO restore (the watchdog timer is the last resort).
        try:
            s2_netem.clear(root / "netem-ownership.json",
                           lambda argv, check: command(root, argv, p["timeouts"]["command_seconds"], check),
                           lambda path, data, replace: write_json(path, data, replace=replace), by="finalizer")
            command(root, ["systemctl", "stop", req["tag"] + "-netemwd.timer"], p["timeouts"]["command_seconds"], False)
        except Exception as e:
            errors.append("netem:" + str(e))
    if topology and (root / "cp2-start.json").exists() and not (root / "cp2-stopped.json").exists():
        # CP1 topology: the executor died before it stopped the CP2222 Agents; stop
        # them by this run's tag (cp2_agents.py stops only the units it registered).
        try:
            stopped = topology_support.control(req["topology"]["config"], dict(topology_support.run_ident(req), action="stop"),
                                               topology_support.control_timeout("stop", p), log_path=root / "cp2-control.jsonl")
            write_json(root / "cp2-stopped.json", {"utc": utc(), "by": "finalizer", "result": stopped})
        except Exception as e:
            errors.append("cp2:stop:" + str(e))
    if not (root / "run.json").exists():
        executor = Executor.__new__(Executor)
        executor.root, executor.req = root, req
        executor.p, executor.timeout = p, p["timeouts"]["command_seconds"]
        row = req["row"]
        executor.data = {k: "" for k in RUN_KEYS}
        executor.data.update(run_id=req["run_id"], outcome="INCOMPLETE",
            incomplete_reason="infrastructure: executor early death; " + ";".join(errors), failure_reason="",
            source_sha256=req["fixture"]["source_sha256"], received_sha256="", received_matches_source=None,
            mode=row["mode"], scenario=row["scenario"], variant=row["variant"], repetition=row["repetition"],
            seed=row["seed"], budget_seconds=req["budget_seconds"], scheduler_config=row["scheduler_config"],
            transport="jetstream", startup="gate", gate_passed_utc="", coordinator_started_utc="",
            coordinator_exit_code=-1, file_size_mb=int(row["file_mib"]), chunk_size_kb=int(row["chunk_kib"]),
            ground_truth={a: t for a, t, _ in req["s2"]["agents"]}, fault=None)
        executor.outer = read_json(root / "orchestration.json") if (root / "orchestration.json").exists() else {
            "schema": "dc-orchestration-v1", "run_id": req["run_id"], "planned_run_id": req["planned_run_id"],
            "kind": req["kind"], "batch_id": req["sg_batch_id"], "clock": req["clock"],
            "start_utc": req["created_utc"], "cleanup_complete": not errors}
        failure(root, "dc.finalize", "premature executor death", 20, executor.data["incomplete_reason"])
        executor.seal()
    data = read_json(root / "run.json")
    validate_run_json(data)
    need((root / "orchestration.json").exists(), "outer status missing; block analysis")
    outer = read_json(root / "orchestration.json")
    if errors:
        reason = "finalizer_failure:" + ";".join(errors)
        failure(root, "dc.finalize", "exact identity cleanup verification", 20, reason)
        outer.update(effective_outcome="INCOMPLETE", cleanup_complete=False,
                     analysis_eligible=False, finalizer_reason=reason)
        write_json(root / "orchestration.json", outer, replace=True)
        invalidate_mapping(root, req, reason)
    if outer.get("effective_outcome") not in ("PASS", "FAIL", "INCOMPLETE"):
        # Review G3: the executor died between run.json and orchestration.json
        # (effective_outcome still None): treat as INCOMPLETE and stop the batch.
        reason = "finalizer: effective_outcome missing after executor exit"
        failure(root, "dc.finalize", "outer status without an outcome", 20, reason)
        outer.update(effective_outcome="INCOMPLETE", analysis_eligible=False, finalizer_reason=reason)
        write_json(root / "orchestration.json", outer, replace=True)
        invalidate_mapping(root, req, reason)
    if outer["effective_outcome"] == "INCOMPLETE":
        batch_stop(root, req, outer.get("finalizer_reason", data["incomplete_reason"]))
    write_json(root / "finalized.json", {"utc": utc(), "run_json_sha256": sha(root / "run.json"),
                                      "outcome": data["outcome"], "effective_outcome": outer["effective_outcome"],
                                      "analysis_eligible": False})
    return 0


def main():
    parser = argparse.ArgumentParser()
    subs = parser.add_subparsers(dest="action", required=True)
    r = subs.add_parser("run")
    for name in ("profile", "dc-fixture", "sg-start", "sg-start-sha256", "package",
                 "frozen-source", "nats-server", "nats-sha256", "attempt-parent"):
        r.add_argument("--" + name, required=True)
    r.add_argument("--kind", choices=s2_support.S2_KINDS + s2_supplement.KINDS + topology_support.KINDS, required=True)
    r.add_argument("--plan")
    r.add_argument("--plan-sha256")
    r.add_argument("--planned-id")
    r.add_argument("--pilot-repetition", type=int)
    r.add_argument("--s2-pilot-class", choices=sorted(s2_support.PILOT_CLASSES) + [topology_support.TOPOLOGY_PILOT_CLASS])
    r.add_argument("--s2-pilot-index", type=int)
    r.add_argument("--s2-het-rate", type=int, help="HET calibration pilots only: token-bucket bytes/s candidate")
    r.add_argument("--dc-stale-fixture", help="receipt of the 64 MiB v1 fixture (STC/STB)")
    r.add_argument("--retry-approval")
    for action in ("worker", "finalize"):
        sub = subs.add_parser(action)
        sub.add_argument("--run-dir", required=True)
    a = parser.parse_args()
    try:
        need(os.geteuid() == 0, "manual approved root required; no implicit sudo")
        return {"run": launcher, "worker": worker, "finalize": finalize}[a.action](a)
    except Exception as e:
        failure(None, "dc." + a.action, "single-row interface", 2, str(e))
        return 2

if __name__ == "__main__":
    sys.exit(main())

