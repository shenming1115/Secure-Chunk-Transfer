"""S2 run construction for dc_single.py (pre-registration S2 v0.3).

Only the S2 kinds ("s2", "s2-pilot") use this module; this orchestration
copy refuses the formal and S1 kinds (they run only from code-v5). Source
delivery: nothing here has been executed on Linux.

What differs from the formal construction (dc_support.agents and
dc_single.coordinator_args), all driven by the reviewed plan row:
  * agents per S2 scenario, agent count (G06/G07), the slow-but-honest token
    bucket (HET), and the S2 injection flags with a per-agent -fault-log in the
    run directory (fault-<agent>.jsonl, read by the S2 analysis);
  * Coordinator -chunk-size, -timeout (scenario lease, S2-D16), the S2 flag set
    (B02, G01-G07) and -round-robin-agents for the round-robin modes;
  * Receiver -async-finalize for the S2 flag set;
  * fixture by file size; manifest expectations by size and chunk;
  * per-class budgets and the HET token bucket rate from the lock appendix
    S2-LOCKED-PARAMETERS.json (a delivery member, so its SHA-256 is pinned by
    S2-SHA256SUMS); pilots take per-pilot-class budgets from the pilot profile;
  * TEMP uses the S1 schedule (S2-D14); only TEMP and SH have a fault window;
  * a disk gate before every run (INCOMPLETE and a batch STOP marker when it
    fails); netem (X32-X34) and CP1 topology (T01, T02), including their
    pilots, are refused in code until their implementations are reviewed.
"""
import json
import os
import shutil
from pathlib import Path

import s2_conditions as C
from common import PUBLIC_KEY, need, positive

# Fixtures: AES-256-CTR keystream over zeros with the public key; SHA-256 of the
# streamed output computed before the lock (the 64 MiB v2 value reproduces the
# formal fixture). v1 is the previous file version for STC/STB (IV 01..10).
FIXTURES = {
    "64mib-v2": {"size_bytes": 64 << 20, "iv": "000102030405060708090a0b0c0d0e0f",
                 "sha256": "4926336c9b04cfb2123acf02fff6d5f3156896b19c2f031ee63ed3627d26f92b"},
    "64mib-v1": {"size_bytes": 64 << 20, "iv": "0102030405060708090a0b0c0d0e0f10",
                 "sha256": "d029168693c1c3feb2c48a36e0082ffb2ba0891d2459ffb1b40dea32ea1c52a1"},
    "256mib": {"size_bytes": 256 << 20, "iv": "000102030405060708090a0b0c0d0e0f",
               "sha256": "e564bb9e36a24b6f2d44b817e5bade7ea603e62197fa0dfef5f8f0830d78477b"},
    "1gib": {"size_bytes": 1 << 30, "iv": "000102030405060708090a0b0c0d0e0f",
             "sha256": "369d49c2faf9dcb2b9ae2d80fd87ac56c42cc37704b70cbf90522d3d99c972f1"},
}
FIXTURE_BY_MIB = C.FIXTURE_BY_MIB
STALE_FIXTURE = C.STALE_FIXTURE
assert set(FIXTURE_BY_MIB.values()) | {STALE_FIXTURE} == set(FIXTURES)
assert PUBLIC_KEY == "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

S2_KINDS = ("s2", "s2-pilot")
S2_FLAGS_COORDINATOR = ["-checkpoint-min-interval", "1s", "-dispatch-saturation-break", "-async-final-confirm"]
S2_FLAGS_RECEIVER = ["-async-finalize"]
MIN_FREE_BYTES = 4 << 30      # pre-registration section 11: stop below 4 GiB free
CHUNK_BURST_BYTES = 262144    # HET token bucket burst = one chunk

ROUND_ROBIN_MODES = ("static-round-robin", "greedy-round-robin")


def fixture_name(row):
    name = FIXTURE_BY_MIB.get(int(row["file_mib"]))
    need(name is not None and row.get("fixture", name) == name, "no S2 fixture for this file size")
    return name


def manifest_expectation(row):
    size = FIXTURES[fixture_name(row)]["size_bytes"]
    chunk = int(row["chunk_kib"]) * 1024
    return {"total_file_size": size, "chunk_size": chunk, "total_chunks": -(-size // chunk)}


def check_fixture_receipt(receipt, name):
    f = FIXTURES[name]
    need(receipt.get("size_bytes") == f["size_bytes"] and receipt.get("source_sha256") == f["sha256"],
         "S2 fixture receipt does not match the pre-registered fixture " + name)


# Conditions whose implementation (tc/netem on DC, the CP1 topology scripts)
# has not been written or reviewed. They are refused here, in code, by
# condition and budget class, so a pilot row (phase "pilot") or a profile
# string cannot open them (review A4). Lifting this needs a reviewed change of
# this file.
UNIMPLEMENTED_CONDITIONS = {"X32", "X33", "X34", "T01", "T02"}
UNIMPLEMENTED_BUDGET_CLASSES = {"netem-delay50", "netem-loss05", "netem-rate20", "cp1-topology"}
assert UNIMPLEMENTED_CONDITIONS == {c["condition_id"] for c in C.CONDITIONS if c["budget_class"] in UNIMPLEMENTED_BUDGET_CLASSES}


def phase_allowed(row, profile=None):
    """Refuse netem and CP1 topology conditions and pilots (not implemented)."""
    need(row["condition_id"] not in UNIMPLEMENTED_CONDITIONS and row["budget_class"] not in UNIMPLEMENTED_BUDGET_CLASSES
         and row["phase"] not in ("5-netem", "6-cp1-topology"),
         "netem and CP1 topology are not implemented in this orchestration copy; they cannot run")


# Lock appendix (review A6): the HET rate and the per-class budgets, filled
# from the pilots by the pre-registered rules and reviewed, then committed with
# a new S2-SHA256SUMS. Every value is null until then and the launcher refuses.
LOCKED_PARAMETERS = "S2-LOCKED-PARAMETERS.json"
LOCKED_SCHEMA = "s2-locked-parameters-v1"
LOCKED_BUDGET_CLASSES = sorted({c["budget_class"] for c in C.CONDITIONS} - UNIMPLEMENTED_BUDGET_CLASSES)


HET_RESULT_FIELDS = ("het_rate_limit_bytes_per_second", "het_rate_ratio_median_duration_ms",
                     "het_rate_slow_assignment_to_result_p95_seconds", "het_rate_slow_lease_timeouts")


def _sha_field(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def check_locked(data):
    """Review G2. Schema and budget classes always; with status "locked" every
    value must be filled: het_executable true with the rate, its achieved
    ratio, p95 and timeouts and the proposal SHA-256, or het_executable false
    (no candidate met the lease constraints, section 9) with no rate, the
    proposal SHA-256 and no HET budget; every other budget with its proposal
    SHA-256."""
    need(data.get("schema") == LOCKED_SCHEMA, "S2 lock appendix schema mismatch")
    need(data.get("status") in ("TBD", "locked"), "S2 lock appendix status must be TBD or locked")
    budgets, proposals = data.get("budgets_seconds") or {}, data.get("budget_proposal_sha256") or {}
    need(set(budgets) == set(LOCKED_BUDGET_CLASSES), "S2 lock appendix budget classes mismatch")
    need(set(proposals) == set(LOCKED_BUDGET_CLASSES) - {"centre"}, "S2 lock appendix proposal classes mismatch")
    need(all(f in data for f in HET_RESULT_FIELDS + ("het_executable", "het_rate_proposal_sha256")), "S2 lock appendix fields missing")
    if data["status"] != "locked":
        return data
    executable = data["het_executable"]
    need(isinstance(executable, bool), "locked appendix: het_executable must be true or false")
    need(_sha_field(data["het_rate_proposal_sha256"]), "locked appendix: HET rate proposal SHA-256 missing")
    if executable:
        need(all(data[f] is not None for f in HET_RESULT_FIELDS), "locked appendix: HET rate, ratio, p95 or timeouts missing")
        positive(data["het_rate_limit_bytes_per_second"], "locked HET rate", integer=True)
    else:
        need(all(data[f] is None for f in HET_RESULT_FIELDS), "locked appendix: HET not executable but a rate is filled")
    for cls in LOCKED_BUDGET_CLASSES:
        if cls == "het" and not executable:
            need(budgets[cls] is None and proposals[cls] is None, "locked appendix: HET not executable but a HET budget is filled")
            continue
        positive(budgets[cls], "locked budget for " + cls, integer=True)
        if cls != "centre":
            need(_sha_field(proposals[cls]), "locked appendix: budget proposal SHA-256 missing for " + cls)
    return data


def load_locked(directory):
    return check_locked(json.loads((Path(directory) / LOCKED_PARAMETERS).read_text(encoding="utf-8")))


def het_allowed(row, locked):
    """HET rows and HET budget pilots refuse when the lock appendix says no
    candidate rate met the lease constraints (section 9 fallback)."""
    need(not (row["scenario"] == C.HET and locked.get("het_executable") is False),
         "HET is not executable (no calibrated rate met the lease constraints): HET conditions are not run")


def budget_seconds(locked, profile, row, kind, pilot_class=None):
    """Plan rows: the per-class budget of the lock appendix. Pilots: the
    per-pilot-class budget of the pilot profile (review B8)."""
    if kind == "s2-pilot":
        value = (profile.get("s2_pilot_budgets_seconds") or {}).get(pilot_class)
        positive(value, "S2 pilot budget for pilot class " + str(pilot_class), integer=True)
        return value
    value = locked["budgets_seconds"].get(row["budget_class"])
    positive(value, "S2 budget for " + row["budget_class"] + " (lock appendix)", integer=True)
    return value


def het_rate(locked):
    value = locked.get("het_rate_limit_bytes_per_second")
    positive(value, "HET token-bucket rate (lock appendix, S2-D11)", integer=True)
    return value


def _fault_log(root, agent_id):
    return ["-fault-log", str(root / ("fault-" + agent_id + ".jsonl"))]


def agents(row, root, stale_dir, locked, het_rate_override=None):
    """(agent_id, ground_truth, extra flags) for every Agent of the run, in
    launch order; the round-robin partition uses this order. Every injecting
    Agent writes -fault-log (analysis only; review B11)."""
    scenario, n = row["scenario"], int(row["agents"])
    honest = [("normal-agent", "honest", []), ("healthy-extra-2", "honest", []), ("healthy-extra-3", "honest", [])]
    if scenario == C.PM:
        need(2 <= n <= 8, "PM agent count")
        extra = [("healthy-extra-" + str(i), "honest", []) for i in range(4, n + 1)]
        return [("evil-agent", "persistently_malicious", ["-tamper-rate", "1.0"] + _fault_log(root, "evil-agent"))] + (honest + extra)[: n - 1]
    need(n == 4, "only the PM scale points change the agent count")
    if scenario == C.TEMP:
        return [("temporary-agent", "intermittently_unavailable", []), ("normal-agent", "honest", []),
                ("second-honest-agent", "honest", []), ("healthy-extra-3", "honest", [])]
    if scenario == C.SH:
        return [("network-agent-a", "intermittently_unavailable", []), ("network-agent-b", "intermittently_unavailable", []),
                ("on-off-agent", "on_off_malicious", ["-on-off-period", "4", "-on-off-malicious", "1"] + _fault_log(root, "on-off-agent")),
                ("normal-agent", "honest", [])]
    if scenario == C.HET:
        value = het_rate_override if het_rate_override is not None else het_rate(locked)
        positive(value, "HET token-bucket rate", integer=True)
        rate = ["-rate-limit-bytes-per-second", str(value), "-rate-limit-burst-bytes", str(CHUNK_BURST_BYTES)]
        return [("slow-agent", "slow_honest", rate)] + honest
    if scenario == C.NORM:
        return [("normal-agent", "honest", []), ("healthy-extra-1", "honest", []), ("healthy-extra-2", "honest", []), ("healthy-extra-3", "honest", [])]
    if scenario == C.SLOW3:
        return [("slow-agent", "slow_honest", ["-slow", "3s"])] + honest
    attacks = {
        C.MDT_O: ["-metadata-tamper-rate", "1.0", "-metadata-tamper-field", "offset"],
        C.MDT_I: ["-metadata-tamper-rate", "1.0", "-metadata-tamper-field", "index"],
        C.MDT_S: ["-metadata-tamper-rate", "1.0", "-metadata-tamper-field", "session"],
        C.RPL: ["-replay-rate", "1.0"],
        C.FRG: ["-forge-completed-rate", "1.0"],
    }
    # Only STC/STB use the stale fixture; the launcher passes stale_dir None for
    # every other scenario (pilot-phase finding 2026-11-07: building these two
    # entries unconditionally raised TypeError for MDT, RPL and FRG rows).
    if scenario in (C.STC, C.STB):
        need(stale_dir is not None, "stale scenarios need the 64 MiB v1 fixture directory")
        attacks[C.STC] = ["-stale-content-file", str(stale_dir / "source.bin"), "-stale-content-rate", "1.0"]
        attacks[C.STB] = ["-stale-bundle-manifest", str(root / "manifest-v1.json"), "-stale-bundle-file",
                          str(stale_dir / "source.bin"), "-stale-bundle-rate", "1.0"]
    need(scenario in attacks, "unknown S2 scenario")
    return [("attack-agent", "persistently_malicious", attacks[scenario] + _fault_log(root, "attack-agent"))] + honest


STALE_FILE_VERSION = "0"  # current file keeps the formal default -file-version 1


def stale_prepare_args(coordinator_binary, root, stale_dir):
    """STB only: prepare the previous version's manifest with this run's
    temporary secret (authentic metadata of an older version; its own random
    session and -file-version 0)."""
    return [coordinator_binary, "-file", str(stale_dir / "source.bin"), "-secret-file", str(root / "secret.txt"),
            "-chunk-size", "262144", "-manifest-version", "2", "-file-version", STALE_FILE_VERSION,
            "-prepare-only", "-manifest-out", str(root / "manifest-v1.json")]


def has_fault_window(scenario):
    """Only TEMP (S1 schedule) and SH (formal schedule) have a fault window;
    every other S2 scenario injects by rate from the first task."""
    return scenario in (C.TEMP, C.SH)


def fault_schedule(row):
    return "s1" if row["scenario"] == C.TEMP else "v1"


def coordinator_args(row, agent_ids):
    """S2 replacements and additions to the formal Coordinator arguments.
    "mode_args" are the arguments the Coordinator validates together with -mode
    before anything else, so the prepare (-prepare-only) needs them as well as the
    run (pilot finding 2026-11-07: round-robin modes require -round-robin-agents);
    "extra" (run only) is unchanged and still ends with them."""
    chunk = str(int(row["chunk_kib"]) * 1024)
    out = {"chunk_size": chunk, "timeout": str(int(row["lease_seconds"])) + "s", "extra": [], "mode_args": []}
    if row["flag_set"] == "S":
        out["extra"] += S2_FLAGS_COORDINATOR
    else:
        need(row["flag_set"] == "F", "unknown flag set")
    if row["mode"] in ROUND_ROBIN_MODES:
        out["mode_args"] = ["-round-robin-agents", ",".join(agent_ids)]
    out["extra"] += out["mode_args"]
    return out


def receiver_extra(row):
    return list(S2_FLAGS_RECEIVER) if row["flag_set"] == "S" else []


def disk_free_ok(path, reserved_bytes=0):
    """(ok, free bytes): the section 11 gate. reserved_bytes is space this run
    already took (the payload copy), counted back so the threshold stays
    4 GiB before the run, not 4 GiB plus the file (review G4). The caller
    records INCOMPLETE and a batch STOP marker when it fails (review A14)."""
    free = shutil.disk_usage(path).free
    return free + reserved_bytes >= MIN_FREE_BYTES, free


def disk_gate(path, reserved_bytes=0):
    ok, free = disk_free_ok(path, reserved_bytes)
    need(ok, f"disk_gate: less than 4 GiB free under {path} ({free} bytes free, {reserved_bytes} bytes of this run's payload counted back): batch must stop")
    return free


def het_rate_of(specs):
    """The token-bucket rate actually passed to the slow Agent, or None."""
    for _, _, extra in specs:
        if "-rate-limit-bytes-per-second" in extra:
            return int(extra[extra.index("-rate-limit-bytes-per-second") + 1])
    return None


# Pilots (pre-registration section 9): plan-external rows, only those in the
# registered pilot list (s2_conditions.pilot_list, written to pilots.csv).
PILOT_CLASSES = C.PILOT_CLASSES


def pilot_row(pilot_class, repetition, index, het_rate=None):
    """The row of registered pilot `index`; class, repetition and (for HET
    calibration only) the token-bucket rate must match the registration."""
    entry = next((r for r in C.pilot_list() if r["pilot_index"] == index), None)
    need(entry is not None, "unregistered S2 pilot index")
    need(entry["pilot_class"] == pilot_class and entry["repetition"] == repetition, "S2 pilot class/repetition mismatch")
    if pilot_class == "het-calibration":
        need(het_rate == entry["het_rate"], "HET calibration pilot rate differs from its registration")
    else:
        need(het_rate is None, "only HET calibration pilots take a rate")
    c = C.condition(entry["condition_id"])
    return {"run_id": entry["run_id"], "phase": "pilot", "condition_id": c["condition_id"],
            "scenario": c["scenario"], "mode": c["mode"], "variant": c["variant"], "repetition": repetition, "seed": entry["seed"],
            "flag_set": c["flag_set"], "lease_seconds": c["lease_seconds"], "file_mib": c["file_mib"], "chunk_kib": c["chunk_kib"],
            "agents": c["agents"], "fixture": C.fixture_of(c), "stale_fixture": C.stale_fixture_of(c),
            "budget_class": c["budget_class"], "scheduler_config": c["scheduler_config"],
            "scheduler_config_sha256": C.CONFIG_SHA.get(c["scheduler_config"], "")}


PAYLOAD_SHA_KEYS = {"source.bin": "source_sha256", "received.bin": "received_sha256"}


def delete_payloads(root, run_json_path):
    """S2 disk budget (section 11), review A13. A payload is deleted only when
    run.json, read back from disk, holds its non-empty SHA-256 and that SHA-256
    matches the file; the JetStream store (nats-data) is deleted after the run.
    File-system and parse errors never raise: returns {"deleted": [...],
    "kept": {name: reason}} so the caller can still update orchestration.json
    and the attempt mapping. Only OSError and ValueError are caught (review
    G3): the executor's SIGTERM EvidenceError still propagates."""
    import hashlib
    result = {"deleted": [], "kept": {}}
    try:
        recorded = json.loads(Path(run_json_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        recorded = {}
        result["kept"]["run.json"] = "unreadable: " + str(e)
    for name, key in PAYLOAD_SHA_KEYS.items():
        path = root / name
        if not path.exists():
            continue
        try:
            digest = recorded.get(key)
            if not (isinstance(digest, str) and len(digest) == 64):
                result["kept"][name] = "no SHA-256 recorded in run.json"
                continue
            h = hashlib.sha256()
            with path.open("rb") as f:
                for block in iter(lambda: f.read(1 << 20), b""):
                    h.update(block)
            if h.hexdigest() != digest:
                result["kept"][name] = "file differs from the SHA-256 in run.json"
                continue
            path.unlink()
            result["deleted"].append(name)
        except OSError as e:
            result["kept"][name] = "delete failed: " + str(e)
    store = root / "nats-data"
    if store.exists():
        if store.is_symlink() or not store.is_dir():
            result["kept"]["nats-data"] = "not a plain directory"
        else:
            try:
                shutil.rmtree(store)
                result["deleted"].append("nats-data")
            except OSError as e:
                result["kept"]["nats-data"] = "delete failed: " + str(e)
    return result


S2_DELIVERY_MEMBERS = {
    "dc_single.py", "dc_support.py", "common.py", "bound_exec.py", "sg_batch.py", "sg_reconcile.py", "fixture64.py",
    "s2_conditions.py", "s2_support.py", "s2_plan.py", "s2_check.py", "plan.csv", "pilots.csv", "jetstream-create-wire.json",
    "profile.s2.TBD.json", "S2-README.md", LOCKED_PARAMETERS,
    # S2 supplement (lock record 13.21): netem and the supplement kinds/appendix.
    "s2_netem.py", "s2_supplement.py", "S2-SUPPLEMENT-PARAMETERS.json",
    # S2 supplement CP1 topology (lock record 13.21-T): T01/T02 kinds, CP2222
    # controller (also verified against CP2222), batch, reconcile and appendix.
    "topology_support.py", "cp2_agents.py", "topology_batch.py", "topology_reconcile.py", "S2-TOPOLOGY-PARAMETERS.json",
}


def verify_s2_delivery(directory):
    """Every S2-SHA256SUMS member exists with its recorded SHA-256, and the
    manifest lists exactly the S2 delivery members."""
    import hashlib
    import re
    from pathlib import Path
    from common import trusted_file
    seen = set()
    for line in trusted_file(Path(directory) / "S2-SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, member = line.split("  ", 1)
        need(re.fullmatch("[a-f0-9]{64}", digest) and re.fullmatch("[A-Za-z0-9_.-]+", member) and member not in seen,
             "unsafe or duplicate S2 manifest member")
        need(hashlib.sha256(trusted_file(Path(directory) / member).read_bytes()).hexdigest() == digest,
             "S2 delivery member changed: " + member)
        seen.add(member)
    need(seen == S2_DELIVERY_MEMBERS, "S2 delivery member set mismatch")


def verify_s2_binary(path, expected_sha):
    """The S2 build's binary with the SHA-256 pinned in the reviewed S2 profile."""
    import hashlib
    from common import trusted_file
    p = trusted_file(path)
    need(isinstance(expected_sha, str) and len(expected_sha) == 64, "S2 binary SHA not pinned in the profile")
    need(os.access(p, os.X_OK) and hashlib.sha256(p.read_bytes()).hexdigest() == expected_sha, "S2 binary SHA mismatch")
    return str(p)
