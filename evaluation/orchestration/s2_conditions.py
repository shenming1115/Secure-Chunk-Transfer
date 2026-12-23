"""S2 supplementary study (pre-registration S2 v0.3): the condition table,
seeds, run identifiers, plan order and plan validation. Standard library
only; no execution, no I/O except reading a supplied plan for validation."""
import csv
import hashlib
from pathlib import Path

# Scenario names (pre-registration section 3; analysis hypotheses-s2.json).
PM = "persistent-malicious"
TEMP = "temporary-timeout-and-recovery"
SH = "shared-network-fault-with-malicious-control"
HET = "heterogeneous-slow-honest"
STC = "stale-content"
STB = "stale-bundle"
MDT_O = "metadata-tamper-offset"
MDT_I = "metadata-tamper-index"
MDT_S = "metadata-tamper-session"
RPL = "replay"
FRG = "forged-completion"
SLOW3 = "slow-fixed-3s"
NORM = "normal"
SCENARIOS = (PM, TEMP, SH, HET, STC, STB, MDT_O, MDT_I, MDT_S, RPL, FRG, SLOW3, NORM)
ATTACK_SCENARIOS = (STC, STB, MDT_O, MDT_I, MDT_S, RPL, FRG)

# Scheduler configuration per mode; raw-file SHA-256 as pinned by code-v5
# (dc_support.CONFIG_SHA, unchanged in the S2 system under test).
FULL = "config/scheduler.example.json"
FIXED = "config/ablation.fixed-threshold.json"
REPEAT3 = "config/scheduler.repeat3-candidate.json"
CONFIG_SHA = {
    FIXED: "c34015ef7829ebb305e4ecaaab62aa958a5d2285f6d7e4565b0534ce828eadc3",
    FULL: "c03d0a89824db348a4decfc3c7308be8a4596def2d0e9c62670cd8634efb40b2",
    REPEAT3: "8a0916c9f6bc4d023ad3d5c84fe37e1eddb7b738d26597c39662f119ee452789",
}
MODE_CONFIG = {
    "dual-trust-adaptive-repeat3": REPEAT3,
    "dual-trust-adaptive": FULL,
    "verification-driven-fixed": FIXED,
    "verification-only": "",
    "performance-only": "",
    "static-round-robin": "",
    "greedy-round-robin": "",
    "cp1-fixed": FULL,       # the Coordinator applies scheduler.ConfigureCP1Fixed
    "cp1-additive": FULL,    # the Coordinator applies scheduler.ConfigureCP1Additive
}

# Lease (S2-D16): PM and the new attack scenarios 10 s, the others 2 s; in
# the scale sweep (PM) 10 s x chunk / 256 KiB for chunks >= 256 KiB.
LEASE_10S = (PM,) + ATTACK_SCENARIOS


def lease_seconds(scenario, chunk_kib):
    base = 10 if scenario in LEASE_10S else 2
    return base * chunk_kib // 256 if chunk_kib >= 256 else base


# Phases in run order (pre-registration section 9).
PHASES = ("1-confirmatory", "2-bridging", "3-scale", "4-descriptive", "5-netem", "6-cp1-topology")
CENTRE = {"file_mib": 64, "chunk_kib": 256, "agents": 4}

# Fixture served by SG for each file size (one fixture per SG batch), and the
# previous-version fixture the stale scenarios read on DC.
FIXTURE_BY_MIB = {64: "64mib-v2", 256: "256mib", 1024: "1gib"}
STALE_FIXTURE = "64mib-v1"


def _c(cid, phase, scenario, mode, variant, reps, flag_set="F", budget_class="centre", **size):
    shape = {**CENTRE, **size}
    return {"condition_id": cid, "phase": phase, "scenario": scenario, "mode": mode, "variant": variant, "repetitions": reps,
            "flag_set": flag_set, "budget_class": budget_class, **shape,
            "lease_seconds": lease_seconds(scenario, shape["chunk_kib"]),
            "scheduler_config": MODE_CONFIG[mode]}


R3, AD = "dual-trust-adaptive-repeat3", "dual-trust-adaptive"
CONDITIONS = [
    # 4.1 confirmatory (formal flags, 64 MiB)
    _c("K01", PHASES[0], SH, R3, "full", 20),
    _c("K02", PHASES[0], SH, AD, "full", 20),
    _c("K03", PHASES[0], SH, "verification-driven-fixed", "full", 20),
    _c("K04", PHASES[0], HET, AD, "full", 20, budget_class="het"),
    _c("K05", PHASES[0], HET, "static-round-robin", "full", 20, budget_class="het"),
    _c("K06", PHASES[0], PM, R3, "full", 20),
    _c("K07", PHASES[0], TEMP, R3, "full", 20, budget_class="temp-s1"),
    _c("K08", PHASES[0], HET, R3, "full", 20, budget_class="het"),
    _c("K09", PHASES[0], STC, R3, "full", 10),
    _c("K10", PHASES[0], STB, R3, "full", 10),
    _c("K11", PHASES[0], MDT_O, R3, "full", 10),
    _c("K12", PHASES[0], RPL, R3, "full", 10),
    # 4.2 bridging
    _c("B01", PHASES[1], PM, AD, "full", 5),
    _c("B02", PHASES[1], PM, AD, "s2-flags", 5, flag_set="S"),
    # 4.3 scale sweep (S2 flags, PM, adaptive)
    _c("G01", PHASES[2], PM, AD, "s2-scale-g01", 5, flag_set="S", budget_class="g01", file_mib=256),
    _c("G02", PHASES[2], PM, AD, "s2-scale-g02", 5, flag_set="S", budget_class="g02", file_mib=1024),
    _c("G03", PHASES[2], PM, AD, "s2-scale-g03", 5, flag_set="S", budget_class="g03", chunk_kib=64),
    _c("G04", PHASES[2], PM, AD, "s2-scale-g04", 5, flag_set="S", budget_class="g04", chunk_kib=1024),
    _c("G05", PHASES[2], PM, AD, "s2-scale-g05", 5, flag_set="S", budget_class="g05", chunk_kib=4096),
    _c("G06", PHASES[2], PM, AD, "s2-scale-g06", 5, flag_set="S", budget_class="g06", agents=2),
    _c("G07", PHASES[2], PM, AD, "s2-scale-g07", 5, flag_set="S", budget_class="g07", agents=8),
    # 4.4 descriptive (formal flags, 64 MiB)
    _c("X01", PHASES[3], HET, "greedy-round-robin", "full", 10, budget_class="het"),
]
# X07 would be (HET, static-round-robin, full), identical to K05 (review A1):
# it is not run; the descriptive HET static-round-robin data come from K05, as
# adaptive and repeat3 come from the confirmatory conditions. The ID stays
# reserved so the other X IDs keep their numbers.
RESERVED_CONDITION_IDS = {"X07": "K05"}
_n = 2
for _scenario in (PM, HET, SH):
    for _mode in ("static-round-robin", "performance-only", "verification-only", "cp1-fixed", "cp1-additive"):
        if f"X{_n:02d}" not in RESERVED_CONDITION_IDS:
            CONDITIONS.append(_c(f"X{_n:02d}", PHASES[3], _scenario, _mode, "full", 5,
                                 budget_class="het" if _scenario == HET else "centre"))
        _n += 1
for _scenario in ATTACK_SCENARIOS:
    for _mode in (AD, "cp1-fixed"):
        CONDITIONS.append(_c(f"X{_n:02d}", PHASES[3], _scenario, _mode, "full", 5))
        _n += 1
CONDITIONS.append(_c("X31", PHASES[3], SLOW3, AD, "full", 5, budget_class="slow3"))
CONDITIONS += [
    _c("X32", PHASES[4], PM, AD, "netem-delay50", 5, budget_class="netem-delay50"),
    _c("X33", PHASES[4], PM, AD, "netem-loss05", 5, budget_class="netem-loss05"),
    _c("X34", PHASES[4], PM, AD, "netem-rate20", 5, budget_class="netem-rate20"),
    _c("T01", PHASES[5], NORM, AD, "cp1-topology", 5, budget_class="cp1-topology"),
    _c("T02", PHASES[5], PM, AD, "cp1-topology", 5, budget_class="cp1-topology"),
]
EXPECTED_ROWS = 425  # 200 confirmatory + 10 bridging + 35 scale + 170 descriptive + 10 CP1 topology

# Seeds (pre-registration section 9). A run with seed s gives its Agents
# s + 1 .. s + 8; pilots are spaced by 10 so their Agent seeds never meet
# another pilot's seed.
SEED_BASE = 26110000
AGENT_SEED_OFFSETS = range(1, 9)  # agent seeds run_seed + 1 .. + 8
PILOT_SEED_BASE = 26100000        # pilot i: 26100000 + 10 * i
PILOT_SEED_STEP = 10
MAX_PILOTS = 99                   # pilot seeds and their Agents stay within 26100010..26100998
ORDER_SALT = "26110201-S2\n"
OCCUPIED_SEED_RANGES = (           # (first, last) inclusive: every seed used before S2
    (24019566, 24038570, "formal and S1 runs 24018566 + rep*1000 (rep 1..20), agents +1..+4"),
    (24018566, 24018585, "formal base / analysis seed; config/experiments provenance plans (24018566..24018585)"),
    (24019566, 24023570, "config/experiments campaign seeds 24019566, 24020566, 24021566, 24022566, 24023566, agents +1..+4"),
    (99000001, 99000010, "formal pilots 99000001..99000006, agents +1..+4"),
    (26100001, 26100004, "S2 DC 1 GiB diagnostic smoke runs (2026-11-03): agent seeds 26100000 + 1..4"),
)


def run_seed(rep):
    return SEED_BASE + rep * 1000


def pilot_seed(index):
    return PILOT_SEED_BASE + PILOT_SEED_STEP * index


def _with_agents(seed):
    return {seed} | {seed + k for k in AGENT_SEED_OFFSETS}


def seeds_do_not_overlap(max_rep=20, pilots=MAX_PILOTS):
    plan = set().union(*(_with_agents(run_seed(rep)) for rep in range(1, max_rep + 1)))
    pilot_sets = [_with_agents(pilot_seed(i)) for i in range(1, pilots + 1)]
    pilot = set().union(*pilot_sets)
    if sum(len(s) for s in pilot_sets) != len(pilot):
        raise ValueError("pilot seeds and their Agent seeds overlap each other")
    if plan & pilot:
        raise ValueError(f"plan and pilot seeds overlap: {sorted(plan & pilot)[:5]}")
    for first, last, what in OCCUPIED_SEED_RANGES:
        clash = sorted(s for s in plan | pilot if first <= s <= last)
        if clash:
            raise ValueError(f"S2 seeds overlap an occupied range {first}..{last} ({what}): {clash[:5]}")
    return True


def run_id(c, rep):
    return f"S2-{c['condition_id']}-{c['scenario']}-{c['mode']}-{c['variant']}-r{rep}"


PLAN_COLUMNS = ("run_id", "phase", "condition_id", "scenario", "mode", "variant", "repetition", "seed", "flag_set",
                "lease_seconds", "file_mib", "chunk_kib", "agents", "fixture", "stale_fixture", "budget_class",
                "scheduler_config", "scheduler_config_sha256")


def fixture_of(c):
    return FIXTURE_BY_MIB[c["file_mib"]]


def stale_fixture_of(c):
    return STALE_FIXTURE if c["scenario"] in (STC, STB) else ""


def _order_key(row):
    """Phase; then the fixture group by file size (one SG batch serves one
    fixture; 1 GiB last, review A5); then SHA256-sort within the group."""
    return (row["phase"], row["file_mib"], hashlib.sha256((ORDER_SALT + row["run_id"]).encode("utf-8")).digest(),
            row["run_id"].encode("utf-8"))


def condition_labels_unique():
    """No two conditions share (scenario, mode, variant): the analysis selects
    by condition_id, and duplicated labels would also mean duplicated runs."""
    labels = [(c["scenario"], c["mode"], c["variant"]) for c in CONDITIONS]
    dupes = sorted({l for l in labels if labels.count(l) > 1})
    if dupes:
        raise ValueError(f"conditions with identical labels: {dupes}")
    return True


def plan_rows():
    """Every S2 row, in run order (see _order_key)."""
    seeds_do_not_overlap()
    condition_labels_unique()
    ids = [c["condition_id"] for c in CONDITIONS]
    if len(ids) != len(set(ids)) or set(ids) & set(RESERVED_CONDITION_IDS):
        raise ValueError("duplicate or reserved condition ID")
    rows = []
    for c in CONDITIONS:
        for rep in range(1, c["repetitions"] + 1):
            rows.append({"run_id": run_id(c, rep), "phase": c["phase"], "condition_id": c["condition_id"], "scenario": c["scenario"],
                         "mode": c["mode"], "variant": c["variant"], "repetition": rep, "seed": run_seed(rep), "flag_set": c["flag_set"],
                         "lease_seconds": c["lease_seconds"], "file_mib": c["file_mib"], "chunk_kib": c["chunk_kib"], "agents": c["agents"],
                         "fixture": fixture_of(c), "stale_fixture": stale_fixture_of(c),
                         "budget_class": c["budget_class"], "scheduler_config": c["scheduler_config"],
                         "scheduler_config_sha256": CONFIG_SHA.get(c["scheduler_config"], "")})
    if len(rows) != EXPECTED_ROWS:
        raise ValueError(f"plan has {len(rows)} rows, pre-registration says {EXPECTED_ROWS}")
    if len({r["run_id"] for r in rows}) != len(rows):
        raise ValueError("duplicate run_id")
    return sorted(rows, key=_order_key)


def write_plan(path):
    rows = plan_rows()
    with Path(path).open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=PLAN_COLUMNS, lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow({k: r[k] for k in PLAN_COLUMNS})
    return rows


def validate_plan(path, expected_sha, planned_id=None):
    """Validation only (never executes a row): the supplied plan must hash to
    the reviewed SHA-256 and equal the generator's rows exactly, in order.
    Returns the selected row when planned_id is given."""
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != expected_sha:
        raise ValueError("reviewed S2 plan SHA mismatch")
    with Path(path).open(encoding="utf-8", newline="") as f:
        supplied = list(csv.DictReader(f))
    expected = [{k: str(v) for k, v in r.items() if k in PLAN_COLUMNS} for r in plan_rows()]
    if [dict(r) for r in supplied] != expected:
        raise ValueError("S2 plan differs from the pre-registered generator output")
    if planned_id is None:
        return None
    selected = [r for r in supplied if r["run_id"] == planned_id]
    if len(selected) != 1:
        raise ValueError("selected S2 plan ID missing")
    row = dict(selected[0])
    for key in ("repetition", "seed", "lease_seconds", "file_mib", "chunk_kib", "agents"):
        row[key] = int(row[key])
    return row


def condition(condition_id):
    for c in CONDITIONS:
        if c["condition_id"] == condition_id:
            return c
    raise KeyError(condition_id)


# Pilots (pre-registration section 9): plan-external, seeds 26100000 + 10 x
# index, never in the analysis (run IDs start with S2-PILOT-). Budget pilots:
# three per budget class (HET from adaptive and static-round-robin together).
# Calibration: the HET token bucket at fixed candidate rates, two runs each;
# the rate is then proposed by sg_reconcile.py s2-het-rate-proposal under the
# pre-registered rule. Linux checks (review B15): one STC and one STB pilot.
# netem pilots stay registered but refuse to run, like their conditions.
PILOT_CLASSES = {
    # pilot class -> condition it runs
    "het-calibration": "K04",
    "het": "K04", "het-static": "K05", "temp-s1": "K07", "slow3": "X31",
    "g01": "G01", "g02": "G02", "g03": "G03", "g04": "G04", "g05": "G05", "g06": "G06", "g07": "G07",
    "netem-delay50": "X32", "netem-loss05": "X33", "netem-rate20": "X34",
    "stc-check": "K09", "stb-check": "K10",
}
PILOT_REPETITIONS = {"stc-check": 1, "stb-check": 1}  # every other budget class: 3
# HET token-bucket candidates (bytes/s), two calibration pilots each. The first
# four were registered in v0.2; review F1 (v0.3.1) adds faster ones, registered
# after every existing pilot so earlier indices and seeds do not move. With two
# workers sharing one bucket the slow Agent waits about 2 x 262144 / R per chunk:
# 0.25 s at 2 MiB/s ... 2.0 s at 256 KiB/s (estimate in S2-PLAN).
HET_CALIBRATION_RATES_V02 = (655360, 524288, 393216, 262144)        # 640, 512, 384, 256 KiB/s
HET_CALIBRATION_RATES_V031 = (2097152, 1572864, 1048576, 786432, 720896)  # 2048, 1536, 1024, 768, 704 KiB/s
HET_CALIBRATION_RATES = HET_CALIBRATION_RATES_V02 + HET_CALIBRATION_RATES_V031
PILOT_COLUMNS = ("pilot_index", "pilot_class", "condition_id", "repetition", "seed", "het_rate", "fixture", "run_id")


def pilot_run_id(pilot_class, condition_id, repetition, het_rate=None):
    suffix = f"-rate{het_rate}" if het_rate else ""
    return f"S2-PILOT-{pilot_class}-{condition_id}{suffix}-r{repetition}"


def pilot_list():
    rows, index = [], 0

    def add(pilot_class, cid, rep, rate=""):
        nonlocal index
        index += 1
        rows.append({"pilot_index": index, "pilot_class": pilot_class, "condition_id": cid, "repetition": rep,
                     "seed": pilot_seed(index), "het_rate": rate, "fixture": fixture_of(condition(cid)),
                     "run_id": pilot_run_id(pilot_class, cid, rep, rate or None)})

    for rate in HET_CALIBRATION_RATES_V02:
        for rep in (1, 2):
            add("het-calibration", "K04", rep, rate)
    for pilot_class, cid in PILOT_CLASSES.items():
        if pilot_class != "het-calibration":
            for rep in range(1, PILOT_REPETITIONS.get(pilot_class, 3) + 1):
                add(pilot_class, cid, rep)
    for rate in HET_CALIBRATION_RATES_V031:  # review F1: appended, earlier indices unchanged
        for rep in (1, 2):
            add("het-calibration", "K04", rep, rate)
    if index > MAX_PILOTS:
        raise ValueError("pilot seeds exceed the reserved range")
    return rows


def pilot_rows_in_file_order():
    """pilots.csv order (review G6): grouped by fixture like the plan (64 MiB,
    256 MiB, 1 GiB), by pilot index inside a group. Pilot batches run one
    fixture at a time; the index is the pilot's identity, not its run order."""
    return sorted(pilot_list(), key=lambda r: (condition(r["condition_id"])["file_mib"], r["pilot_index"]))


def write_pilots(path):
    rows = pilot_rows_in_file_order()
    with Path(path).open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=PILOT_COLUMNS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    return rows
