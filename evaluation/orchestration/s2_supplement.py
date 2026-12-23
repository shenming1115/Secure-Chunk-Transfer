"""S2 supplement (post-lock, lock record 13.21): the pre-registered netem
conditions X32-X34 (plan.csv rows 401-415) and their registered pilots 42-50,
run after the lock as a descriptive supplement with their own kinds, their own
attempt root and their own budget appendix. CP1 topology (T01, T02, rows
416-425) has its own kinds, attempt root (attempts-topology) and appendix in
topology_support (lock record 13.21-T); allowed() here still refuses it.

Nothing here changes the formal S2 path: s2_support.phase_allowed still
refuses netem and topology for the kinds "s2" and "s2-pilot", the lock appendix
S2-LOCKED-PARAMETERS.json is unchanged, and the supplement runs never share an
attempt root with the formal runs (attempt-parent basename "attempts-supplement",
refused for the formal kinds).

Kinds:
  * "s2-supplement-pilot": a registered netem pilot (pilots.csv), with a pilot
    profile (approved_for s2_pilot_candidate) that carries
    s2_supplement_pilot_budgets_seconds for the three netem pilot classes;
  * "s2-supplement": a plan row of phase 5-netem, with the frozen profile
    (approved_for s2_frozen) and the budget from S2-SUPPLEMENT-PARAMETERS.json
    (status "locked"; filled from the supplement pilots by the pre-registered
    rule ceil(max completion x 3 / 10) x 10 via sg_reconcile.py
    s2-supplement-budget-proposal, then committed with a new S2-SHA256SUMS).
"""
import json
from pathlib import Path

import s2_conditions as C
import s2_netem
import topology_support  # CP1 topology kinds (lock record 13.21-T): attempt root and pilot kind only
from common import need, positive

KINDS = ("s2-supplement", "s2-supplement-pilot")
PILOT_KIND = "s2-supplement-pilot"
ATTEMPT_PARENT_NAME = "attempts-supplement"
PARAMETERS = "S2-SUPPLEMENT-PARAMETERS.json"
SCHEMA = "s2-supplement-parameters-v1"
NETEM_CONDITIONS = {"X32": "netem-delay50", "X33": "netem-loss05", "X34": "netem-rate20"}
IMPLEMENTED_BUDGET_CLASSES = sorted(NETEM_CONDITIONS.values())
PROFILE_PILOT_BUDGETS = "s2_supplement_pilot_budgets_seconds"
assert {c["condition_id"]: c["budget_class"] for c in C.CONDITIONS if c["phase"] == "5-netem"} == NETEM_CONDITIONS
assert set(IMPLEMENTED_BUDGET_CLASSES) == set(s2_netem.PROFILES)
assert all(C.PILOT_CLASSES[b] == cid for cid, b in NETEM_CONDITIONS.items())


def is_supplement(kind):
    return kind in KINDS


def is_pilot(kind):
    return kind in ("s2-pilot", PILOT_KIND, topology_support.PILOT_KIND)


def allowed(row, kind):
    """Only the netem conditions (and their registered pilots) run as a
    supplement; CP1 topology is not implemented."""
    need(kind in KINDS, "not a supplement kind")
    cid = row["condition_id"]
    need(cid in NETEM_CONDITIONS and row["budget_class"] == NETEM_CONDITIONS[cid]
         and s2_netem.profile_of(row) == row["budget_class"],
         "only the netem conditions X32-X34 run as the S2 supplement (CP1 topology is not implemented)")
    need(row["phase"] == ("pilot" if kind == PILOT_KIND else "5-netem"), "supplement kind/phase mismatch")
    need(row["scenario"] == C.PM and row["mode"] == "dual-trust-adaptive" and int(row["agents"]) == 4, "netem row is not PM adaptive with four agents")


def check_attempt_parent(path, kind):
    """Supplement kinds only under attempts-supplement, topology kinds only
    under attempts-topology (lock record 13.21-T); formal kinds under neither."""
    name = Path(path).name
    if kind in KINDS:
        need(name == ATTEMPT_PARENT_NAME, "supplement runs need the attempt parent " + ATTEMPT_PARENT_NAME)
    elif topology_support.is_topology(kind):
        need(name == topology_support.ATTEMPT_PARENT_NAME,
             "topology runs need the attempt parent " + topology_support.ATTEMPT_PARENT_NAME)
    else:
        need(name not in (ATTEMPT_PARENT_NAME, topology_support.ATTEMPT_PARENT_NAME),
             "formal S2 kinds never run under " + ATTEMPT_PARENT_NAME + " or " + topology_support.ATTEMPT_PARENT_NAME)


def _sha_field(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def check_parameters(data):
    need(data.get("schema") == SCHEMA, "supplement parameters schema mismatch")
    need(data.get("status") in ("TBD", "locked"), "supplement parameters status must be TBD or locked")
    budgets, proposals = data.get("budgets_seconds") or {}, data.get("budget_proposal_sha256") or {}
    need(set(budgets) == set(IMPLEMENTED_BUDGET_CLASSES) and set(proposals) == set(IMPLEMENTED_BUDGET_CLASSES),
         "supplement parameters budget classes mismatch")
    need(data.get("netem_profiles") == s2_netem.PROFILES, "supplement parameters netem profiles differ from s2_netem")
    if data["status"] == "locked":
        for cls in IMPLEMENTED_BUDGET_CLASSES:
            positive(budgets[cls], "supplement budget for " + cls, integer=True)
            need(_sha_field(proposals[cls]), "supplement budget proposal SHA-256 missing for " + cls)
    return data


def load_parameters(directory):
    return check_parameters(json.loads((Path(directory) / PARAMETERS).read_text(encoding="utf-8")))


def budget_seconds(params, profile, row, kind, pilot_class=None):
    if kind == PILOT_KIND:
        value = (profile.get(PROFILE_PILOT_BUDGETS) or {}).get(pilot_class)
        positive(value, "supplement pilot budget for pilot class " + str(pilot_class), integer=True)
        return value
    need(params.get("status") == "locked", "supplement parameters are not locked: supplement plan rows cannot run")
    value = params["budgets_seconds"].get(row["budget_class"])
    positive(value, "supplement budget for " + row["budget_class"], integer=True)
    return value


def watchdog_seconds(total_bound_seconds, teardown_seconds):
    """The netem watchdog fires after the executor's RuntimeMaxSec, both
    possible stop phases and a margin, so it only acts when the executor and
    the finalizer both failed to clear."""
    return int(total_bound_seconds) + 2 * int(teardown_seconds) + 120


class MemoryPeaks:
    """Per-role memory peak, supplement kinds only (lock record 13.21; the
    formal S2 runs did not record memory, 13.20). Evidence only: every read
    error is recorded, nothing raises, nothing changes outcome, validity or
    resource limits.

    Sources: cgroup v2 memory.peak sampled at every guard observation while the
    role's cgroup exists (the maximum is kept), then read once more just before
    the unit is stopped; if the cgroup is gone (a short-lived role that exited:
    systemd removes its cgroup), systemd's MemoryPeak property instead. The
    reported peak is the maximum over all successful reads."""

    def __init__(self, cgroup_root="/sys/fs/cgroup"):
        self.cgroup_root = Path(cgroup_root)
        self.roles = {}

    def _entry(self, role):
        return self.roles.setdefault(role, {"peak_bytes": None, "sources": [], "samples": 0, "errors": []})

    def _note(self, entry, value, source):
        if value is not None:
            entry["peak_bytes"] = value if entry["peak_bytes"] is None else max(entry["peak_bytes"], value)
            if source not in entry["sources"]:
                entry["sources"].append(source)

    def _error(self, entry, text):
        if len(entry["errors"]) < 5 and text not in entry["errors"]:
            entry["errors"].append(text[:200])

    def read_cgroup(self, cgroup):
        """memory.peak in bytes, or raises (OSError/ValueError)."""
        if not (isinstance(cgroup, str) and cgroup.startswith("/") and ".." not in cgroup.split("/")):
            raise ValueError("invalid cgroup path")
        text = (self.cgroup_root / cgroup.lstrip("/") / "memory.peak").read_text(encoding="ascii").strip()
        if not text.isdigit():
            raise ValueError("memory.peak not an integer: " + text[:40])
        return int(text)

    def sample(self, role, cgroup):
        entry = self._entry(role)
        try:
            self._note(entry, self.read_cgroup(cgroup), "cgroup memory.peak (guard samples)")
            entry["samples"] += 1
        except (OSError, ValueError) as e:
            self._error(entry, "sample: " + type(e).__name__ + ": " + str(e))

    def sample_all(self, registry, slice_identity=None):
        try:
            for role, saved in list(registry.items()):
                self.sample(role, saved.get("cgroup"))
            if slice_identity:
                self.sample("slice", slice_identity.get("cgroup"))
        except Exception as e:  # evidence only; never disturbs the guard
            self._error(self._entry("_sampler"), type(e).__name__ + ": " + str(e))

    def final(self, role, cgroup, unit, show):
        """Before the unit stops: memory.peak, else systemd MemoryPeak via
        show(unit) -> text (systemctl show --property=MemoryPeak --value)."""
        entry = self._entry(role)
        try:
            self._note(entry, self.read_cgroup(cgroup), "cgroup memory.peak (before stop)")
            return
        except (OSError, ValueError) as e:
            self._error(entry, "final cgroup: " + type(e).__name__ + ": " + str(e))
        if unit is None:
            return
        try:
            text = (show(unit) or "").strip()
            if text.isdigit():
                self._note(entry, int(text), "systemd MemoryPeak (before stop)")
            else:
                self._error(entry, "systemd MemoryPeak: " + (text or "empty")[:40])
        except Exception as e:
            self._error(entry, "systemd MemoryPeak: " + type(e).__name__ + ": " + str(e))

    def result(self):
        return {"schema": "s2-memory-peak-v1",
                "note": "evidence only (supplement runs); bytes; max over guard samples of cgroup memory.peak and one read before stop",
                "roles": self.roles}
