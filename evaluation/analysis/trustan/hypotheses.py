"""Evaluation of the pre-registered hypotheses described in hypotheses.json."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from . import s2, stats
from .metrics import RunMetrics, run_metrics
from .runs import BUDGET_MISMATCH, EVIDENCE_ERROR_PREFIX, Run

# ΔS == 0 is judged with an absolute tolerance (float noise in S).
DELTA_S_TOLERANCE = 1e-9
PREDICTED_DIRECTIONS = ("a_lt_b", "a_gt_b", "two_sided")
SUPPORTED, NOT_SUPPORTED = "SUPPORTED", "NOT_SUPPORTED"


def delta_s_is_zero(value: float) -> bool:
    return abs(value) <= DELTA_S_TOLERANCE


# ------------------------------------------------------------ run selection

def matches(run: Run, selector: dict | None) -> bool:
    """selector: {field: value | [values]} over mode, scenario, variant."""
    for key, wanted in (selector or {}).items():
        value = getattr(run, key)
        if isinstance(wanted, list):
            if value not in wanted:
                return False
        elif value != wanted:
            return False
    return True


# --------------------------------------------------------- property checks

def _property_all_malicious_quarantined(m: RunMetrics):
    malicious = [a for a in m.agents.values() if not a.honest]
    if not malicious:
        return None
    return all(a.quarantined for a in malicious)


def _property_honest_delta_s_zero(m: RunMetrics):
    honest = [a for a in m.agents.values() if a.honest and a.delta_s is not None]
    if not honest:
        return None
    return all(delta_s_is_zero(a.delta_s) for a in honest)


def _property_faulted_honest_not_quarantined(m: RunMetrics):
    faulted = [a for a in m.agents.values() if a.faulted]
    if not faulted:
        return None
    return not any(a.quarantined for a in faulted)


def _property_honest_not_quarantined(m: RunMetrics):
    honest = [a for a in m.agents.values() if a.honest]
    if not honest:
        return None
    return not any(a.quarantined for a in honest)


def _isolation_f1(m: RunMetrics):
    """Agent-level isolation F1 = 1, by quarantined state transitions: every
    malicious agent quarantined and no honest agent quarantined. None
    without a malicious agent."""
    malicious = [a for a in m.agents.values() if not a.honest]
    if not malicious:
        return None
    honest = [a for a in m.agents.values() if a.honest]
    return all(a.quarantined for a in malicious) and not any(a.quarantined for a in honest)


def _property_h1(m: RunMetrics):
    """H1: (a) output hash equals the source (run.json
    received_matches_source) and (b) isolation F1 = 1."""
    f1 = _isolation_f1(m)
    detail = {"integrity": m.run.received_matches_source, "isolation_f1_is_1": f1,
              "malicious_quarantined": {a.agent: a.quarantined for a in m.agents.values() if not a.honest},
              "honest_quarantined": [a.agent for a in m.agents.values() if a.honest and a.quarantined]}
    if m.run.received_matches_source is None:
        return None, {**detail, "not_evaluable": "output integrity not recorded (run.json received_matches_source)"}
    if f1 is None:
        return None, {**detail, "not_evaluable": "no malicious agent"}
    return bool(m.run.received_matches_source) and f1, detail


def _delta_s_check(agents):
    """(all ΔS == 0, detail) for the given agents; None when S is missing
    from the decision traces for any of them (ΔS not computable)."""
    gaps = [a.agent for a in agents if a.s_missing_records]
    if gaps:
        return None, {"not_evaluable": "S missing in decision-trace records of " + ", ".join(gaps) + ": ΔS not computable"}
    missing = [a.agent for a in agents if a.delta_s is None]
    if missing:
        return None, {"not_evaluable": "S not in the decision traces for " + ", ".join(missing) + ": ΔS not computable"}
    dropped = {a.agent: {"delta_s": a.delta_s, "security_evidence": a.security_evidence} for a in agents if not delta_s_is_zero(a.delta_s)}
    return not dropped, {"s_dropped": dropped}


def _property_h2a(m: RunMetrics):
    """H2a: every faulted agent has ΔS = 0 and was never quarantined."""
    faulted = _faulted(m)
    if not faulted:
        return None, {"not_evaluable": "no faulted agent"}
    zero, detail = _delta_s_check(faulted)
    detail["faulted_quarantined"] = [a.agent for a in faulted if a.quarantined]
    if zero is None:
        return None, detail
    return zero and not detail["faulted_quarantined"], detail


def _property_h3a(m: RunMetrics):
    """H3a: F1 = 1 (the malicious agent quarantined), FPR = 0 (no honest
    agent quarantined) and ΔS = 0 for both faulted honest agents.
    Prerequisite (reported, not part of the predicate): the decision traces
    show shared_network_degraded."""
    f1 = _isolation_f1(m)
    zero, detail = _delta_s_check(_faulted(m)) if _faulted(m) else (None, {"not_evaluable": "no faulted agent"})
    malicious = [a for a in m.agents.values() if not a.honest]
    honest = [a for a in m.agents.values() if a.honest]
    detail.update(isolation_f1_is_1=f1, honest_quarantined=[a.agent for a in honest if a.quarantined],
                  shared_network_triggered=m.shared_network.triggered if m.shared_network else None)
    # Clause by clause (reported separately; the predicate is unchanged):
    # None = clause not evaluable in this run.
    detail["clauses"] = {
        "f1_malicious_quarantined": all(a.quarantined for a in malicious) if malicious else None,
        "fpr_zero_no_honest_quarantined": (not any(a.quarantined for a in honest)) if honest else None,
        "faulted_delta_s_zero": zero,
        "prerequisite_shared_network_degraded": detail["shared_network_triggered"],
    }
    if f1 is None:
        return None, {**detail, "not_evaluable": "no malicious agent"}
    if zero is None:
        return None, detail
    return f1 and zero, detail


def _legacy(check):
    return lambda m: (check(m), {})


PROPERTIES = {
    "h1_integrity_and_isolation": _property_h1,
    "h2a_faulted_delta_s_zero_not_quarantined": _property_h2a,
    "h3a_isolation_and_faulted_delta_s_zero": _property_h3a,
    "all_malicious_quarantined": _legacy(_property_all_malicious_quarantined),
    "honest_delta_s_zero": _legacy(_property_honest_delta_s_zero),
    "faulted_honest_not_quarantined": _legacy(_property_faulted_honest_not_quarantined),
    "honest_not_quarantined": _legacy(_property_honest_not_quarantined),
}


# ------------------------------------------------------------ run metrics

def _faulted(m: RunMetrics):
    return [a for a in m.agents.values() if a.faulted]


def metric_completion_seconds(m: RunMetrics):
    return m.completion_seconds


def metric_faulted_honest_mean_min_o(m: RunMetrics):
    """Mean over the faulted honest agents of each agent's lowest
    Operational Reliability (pre-registered definition, 2026-10-08). The
    lower of the two would be set by the agent that fails first, which the
    passive shared-network detection cannot protect, and so would mask a
    difference by construction. None if any faulted agent has no record."""
    values = [a.min_o for a in _faulted(m)]
    if not values or any(v is None for v in values):
        return None
    return sum(values) / len(values)


def metric_faulted_honest_deprioritized_rounds(m: RunMetrics):
    """Assignment rounds in which a faulted honest agent was deprioritized
    (summed over faulted honest agents; one per run in the pre-registered
    scenario). None without a faulted agent or without candidate traces."""
    values = [a.deprioritized_rounds for a in _faulted(m)]
    if not values or any(v is None for v in values):
        return None
    return sum(values)


def _no_value_reason(m: RunMetrics, metric: str) -> str:
    """Why a run has no value for a comparison metric (reported per run)."""
    if metric == "completion_seconds":
        return "no completion time (no assignment or no verified final event)"
    faulted = _faulted(m)
    if not faulted:
        return "no faulted honest agent"
    if metric == "faulted_honest_mean_min_o":
        gaps = [a.agent for a in faulted if a.o_missing_records]
        if gaps:
            return "O missing in decision-trace records of " + ", ".join(gaps) + " (not computable, not read as 0)"
        return "a faulted agent never appears in a decision trace"
    return "no decision traces with candidate lists"


METRICS = {
    "completion_seconds": metric_completion_seconds,
    "faulted_honest_mean_min_o": metric_faulted_honest_mean_min_o,
    "faulted_honest_deprioritized_rounds": metric_faulted_honest_deprioritized_rounds,
}

# S2 supplementary study: additional predicates and metrics, registered under
# names the formal and S1 configurations do not use.
for _registry, _extra in ((PROPERTIES, s2.PROPERTIES), (METRICS, s2.METRICS)):
    _clash = set(_registry) & set(_extra)
    if _clash:
        raise RuntimeError(f"S2 registry names clash with formal ones: {sorted(_clash)}")
    _registry.update(_extra)


# -------------------------------------------------------------- evaluation

def load_config(path: str | Path) -> dict:
    with Path(path).open("r", encoding="utf-8") as handle:
        return json.load(handle)


def compute_metrics(runs: list[Run], config: dict) -> list[RunMetrics]:
    penalties = config.get("penalties") or None
    q = int(config.get("quarantine_penalty", 6))
    return [run_metrics(run, quarantine_penalty=q, penalties=penalties) for run in runs if run.valid]


def evaluate_property(spec: dict, metrics: list[RunMetrics]) -> dict:
    """20/20-type property: successes / evaluable runs with a
    Clopper-Pearson interval, no significance test. Every selected run stays
    in the result (a failure is never replaced)."""
    check = PROPERTIES[spec["predicate"]]
    selected = [m for m in metrics if matches(m.run, spec.get("runs"))]
    rows, successes, trials = [], 0, 0
    not_evaluable, s_drop_evidence = {}, {}
    integrity_failures, prerequisite = [], {"triggered": 0, "not_triggered": [], "unknown": 0}
    for m in selected:
        verdict, detail = check(m)
        if verdict is None:
            reason = detail.get("not_evaluable", "not applicable")
            not_evaluable[reason] = not_evaluable.get(reason, 0) + 1
        else:
            trials += 1
            successes += int(verdict)
        if detail.get("integrity") is False:
            integrity_failures.append(m.run.run_id)
        for agent in (detail.get("s_dropped") or {}).values():
            for c in set(agent["security_evidence"]) or {"none recorded"}:
                s_drop_evidence[c] = s_drop_evidence.get(c, 0) + 1
        if "shared_network_triggered" in detail:
            if detail["shared_network_triggered"] is None:
                prerequisite["unknown"] += 1
            elif detail["shared_network_triggered"]:
                prerequisite["triggered"] += 1
            else:
                prerequisite["not_triggered"].append(m.run.run_id)
        rows.append({"run_id": m.run.run_id, "outcome": m.run.outcome, "holds": verdict, **{k: v for k, v in detail.items() if k != "malicious_quarantined"}})
    ci = stats.clopper_pearson(successes, trials)
    expected = spec.get("expected_runs")
    result = {
        "id": spec["id"], "kind": "property", "description": spec.get("description", ""), "predicate": spec["predicate"],
        "role": spec.get("role", ""), "counts_toward_hypothesis": spec.get("counts_toward_hypothesis", True),
        "runs": spec.get("runs"), "selected": len(selected), "successes": successes, "trials": trials,
        "not_applicable": sum(not_evaluable.values()), "not_evaluable": not_evaluable,
        "proportion": asdict(ci), "expected_runs": expected,
        "all_hold": trials > 0 and successes == trials,
        "meets_target": (trials > 0 and successes == trials and not not_evaluable and (expected is None or trials == expected)),
        "integrity_failures": integrity_failures, "s_drop_evidence": s_drop_evidence,
        "rows": rows, "test": "none (property; Clopper-Pearson 95% interval only)",
    }
    if spec["predicate"] == "h3a_isolation_and_faulted_delta_s_zero":
        result["prerequisite_shared_network"] = prerequisite
        result["clauses"] = _clause_summary(rows)
    elif spec["predicate"] in s2.CLAUSES:
        result["clauses"] = _clause_summary(rows, s2.CLAUSES[spec["predicate"]])
        if spec["predicate"] == "s2_sh_integrity_fpr_faulted_delta_s":
            result["prerequisite_shared_network"] = prerequisite
    if spec["predicate"] == "s2_temp_h2a_with_exposure":
        result["exposure"] = s2.exposure_summary(rows)
    return result


H3A_CLAUSES = (
    ("f1_malicious_quarantined", "F1: on-off malicious agent quarantined"),
    ("fpr_zero_no_honest_quarantined", "FPR = 0: no honest agent quarantined"),
    ("faulted_delta_s_zero", "ΔS = 0 for both faulted honest agents"),
    ("prerequisite_shared_network_degraded", "prerequisite: shared_network_degraded in the decision traces (not part of the predicate)"),
)


def _clause_summary(rows: list[dict], clauses=H3A_CLAUSES) -> list[dict]:
    """Per clause: runs where it holds k / runs where it is evaluable n,
    with a Clopper-Pearson 95% interval, and the runs where it failed."""
    out = []
    for key, label in clauses:
        values = [(row["run_id"], (row.get("clauses") or {}).get(key)) for row in rows]
        evaluable = [(run, v) for run, v in values if v is not None]
        k = sum(1 for _, v in evaluable if v)
        out.append({"clause": key, "label": label, "holds": k, "evaluable": len(evaluable),
                    "not_evaluable": len(values) - len(evaluable), "proportion": asdict(stats.clopper_pearson(k, len(evaluable))),
                    "failed_runs": [run for run, v in evaluable if not v]})
    return out


def evaluate_descriptive_by_mode(spec: dict, metrics: list[RunMetrics]) -> dict:
    """Descriptive only: completion time and, per malicious agent, first
    security failure to quarantine, by mode."""
    by_mode = {}
    for m in metrics:
        if not matches(m.run, spec.get("runs")):
            continue
        g = by_mode.setdefault(m.run.mode, {"runs": 0, "completion_seconds": [], "security_failure_to_quarantine_seconds": [],
                                            "malicious_never_quarantined": 0, "malicious_agent_runs": 0, "malicious_quarantined": 0,
                                            "honest_quarantined": 0, "malicious_assignments": [],
                                            "malicious_with_at_most_one_assignment": 0})
        g["runs"] += 1
        g["honest_quarantined"] += sum(1 for a in m.agents.values() if a.honest and a.quarantined)
        if m.completion_seconds is not None:
            g["completion_seconds"].append(m.completion_seconds)
        for a in m.agents.values():
            if a.honest:
                continue
            g["malicious_agent_runs"] += 1
            g["malicious_quarantined"] += int(a.quarantined)
            g["malicious_assignments"].append(a.assignments)
            g["malicious_with_at_most_one_assignment"] += int(a.assignments <= 1)
            if a.security_failure_to_quarantine_seconds is not None:
                g["security_failure_to_quarantine_seconds"].append(a.security_failure_to_quarantine_seconds)
            elif not a.quarantined:
                g["malicious_never_quarantined"] += 1
    for g in by_mode.values():
        g["malicious_quarantine_rate"] = g["malicious_quarantined"] / g["malicious_agent_runs"] if g["malicious_agent_runs"] else None
    summary = {mode: {**g, **{f"{k}_median": _median(g[k]) for k in ("completion_seconds", "security_failure_to_quarantine_seconds")},
                      **{f"{k}_range": [min(g[k]), max(g[k])] if g[k] else None for k in ("completion_seconds", "security_failure_to_quarantine_seconds")}}
               for mode, g in by_mode.items()}
    return {"id": spec["id"], "kind": "descriptive_by_mode", "description": spec.get("description", ""), "role": spec.get("role", ""), "runs": spec.get("runs"),
            "by_mode": summary, "note": "descriptive; no test"}


def _values(metrics: list[RunMetrics], selector: dict, metric: str, fail_value: str | None, config: dict):
    """Metric values of the selected runs.

    fail_value "budget" (completion time only): a FAIL run did not complete
    within its budget and enters with the budget as its completion time, the
    worst possible value. The budget is the run's own budget_seconds
    (required in run.json; a run.json without it is INCOMPLETE); config
    completion_budget_seconds applies to historical stage5 data only.

    Returns (values, records): records hold run_id, outcome, value and
    source ("measured", "budget" or the reason it was excluded)."""
    function = METRICS[metric]
    default_budget = config.get("completion_budget_seconds")
    values, records = [], []
    for m in metrics:
        if not matches(m.run, selector):
            continue
        value, source = function(m), "measured"
        if fail_value == "budget" and m.run.outcome == "FAIL":
            budget = m.run.budget_seconds if m.run.budget_seconds is not None else default_budget
            value, source = (float(budget), "budget") if budget is not None else (None, "excluded: FAIL without budget")
        elif value is None:
            source = "excluded: " + _no_value_reason(m, metric)
        loss = m.first_task_loss
        records.append({"run_id": m.run.run_id, "outcome": m.run.outcome, "value": value, "source": source,
                        "first_task_lost": bool(loss and loss.occurred)})
        if value is not None:
            values.append(float(value))
    return values, records


def mwu_settings(config: dict) -> tuple[int, int]:
    """(resamples, seed) of the permutation Mann-Whitney U (config "mwu")."""
    cfg = config.get("mwu") or {}
    method = cfg.get("method", "permutation")
    if method != "permutation":
        raise ValueError(f"mwu.method {method!r} is not supported (only 'permutation')")
    return int(cfg.get("resamples", stats.MWU_RESAMPLES)), int(cfg.get("seed", stats.MWU_SEED))


def _compare(a: list[float], b: list[float], threshold: dict | None, config: dict, direction: str | None = None) -> dict:
    resamples, seed = mwu_settings(config)
    mw = stats.mann_whitney(a, b, resamples=resamples, seed=seed)
    boot_cfg = config.get("bootstrap") or {}
    boot = stats.bootstrap_median_difference(a, b, resamples=int(boot_cfg.get("resamples", stats.BOOTSTRAP_RESAMPLES)), seed=int(boot_cfg.get("seed", stats.BOOTSTRAP_SEED)))
    threshold_value = None
    if threshold:
        if threshold.get("type") == "fraction_of_b_median" and b:
            threshold_value = threshold["value"] * _median(b)
        elif threshold.get("type") == "absolute":
            threshold_value = float(threshold["value"])
    meaningful = None
    if threshold_value is not None and boot.estimate is not None:
        meaningful = abs(boot.estimate) >= threshold_value
    out = {"n_a": len(a), "n_b": len(b), "values_a": a, "values_b": b, "median_a": _median(a), "median_b": _median(b),
           "u": mw.u, "p_value": mw.p_value, "mwu": {"method": mw.method, "resamples": mw.resamples, "seed": mw.seed},
           "median_difference": asdict(boot),
           "engineering_threshold_value": threshold_value, "engineering_meaningful": meaningful}
    if direction is not None:
        out["predicted_direction"] = direction
        out["ci_excludes_zero_in_direction"] = ci_excludes_zero(boot, direction)
        out["threshold_met_in_direction"] = threshold_met(boot.estimate, threshold_value, direction)
        out["observed_direction"] = observed_direction(boot.estimate)
    return out


def observed_direction(estimate: float | None) -> str | None:
    """Sign of median(a) − median(b): a_lt_b, a_gt_b or equal."""
    if estimate is None:
        return None
    return "a_lt_b" if estimate < 0 else "a_gt_b" if estimate > 0 else "equal"


def ci_excludes_zero(boot: stats.BootstrapCI, direction: str) -> bool | None:
    """The 95% bootstrap interval of median(a) − median(b) lies strictly on
    the predicted side of 0 (a_lt_b: upper bound < 0; a_gt_b: lower > 0;
    two_sided: either, i.e. 0 is outside the interval)."""
    if boot.ci_low is None or boot.ci_high is None:
        return None
    if direction == "two_sided":
        return boot.ci_high < 0 or boot.ci_low > 0
    return boot.ci_high < 0 if direction == "a_lt_b" else boot.ci_low > 0


def threshold_met(estimate: float | None, threshold_value: float | None, direction: str) -> bool | None:
    """The effect median(a) − median(b) reaches the engineering threshold in
    the predicted direction. Same semantics as engineering_meaningful (the
    threshold itself counts, |Δ| >= threshold), plus the sign:
    a_lt_b: Δ <= −threshold; a_gt_b: Δ >= threshold; two_sided: |Δ| >= threshold."""
    if estimate is None or threshold_value is None:
        return None
    if direction == "two_sided":
        return abs(estimate) >= threshold_value
    return estimate <= -threshold_value if direction == "a_lt_b" else estimate >= threshold_value


def confirmatory_decision(result: dict, holm_entry: dict, alpha: float) -> dict:
    """Combined decision for one comparison of the confirmatory family:
    SUPPORTED only if (i) Holm-adjusted p < alpha (strict), (ii) the 95%
    bootstrap interval of the effect excludes 0 in the predicted direction
    and (iii) the effect meets the engineering threshold in the predicted
    direction. Any component false or not computable -> NOT_SUPPORTED.
    For predicted_direction two_sided, "in the predicted direction" means
    either side: the interval excludes 0 and |effect| >= threshold. The
    observed direction is always reported (observed_direction, with the
    comparison's direction_labels, e.g. a_faster / b_faster for H2b)."""
    components = {
        "holm_p_below_alpha": None if holm_entry.get("missing") else bool(holm_entry["p_holm"] < alpha),
        "ci_excludes_zero_in_direction": result.get("ci_excludes_zero_in_direction"),
        "threshold_met_in_direction": result.get("threshold_met_in_direction"),
    }
    d = result["median_difference"]
    flags = []
    if holm_entry.get("missing"):
        flags.append("p-value not computable: entered the Holm family as p = 1 (family size unchanged)")
    for name, value in components.items():
        if value is None and name != "holm_p_below_alpha":
            flags.append(f"{name} not computable")
    return {"verdict": SUPPORTED if all(v is True for v in components.values()) else NOT_SUPPORTED,
            "predicted_direction": result.get("predicted_direction"),
            "observed_direction": result.get("observed_direction"),
            "observed_direction_label": (result.get("direction_labels") or {}).get(result.get("observed_direction"), result.get("observed_direction")),
            **components,
            "p_holm": holm_entry["p_holm"], "alpha": alpha, "effect": d["estimate"], "ci_low": d["ci_low"], "ci_high": d["ci_high"],
            "engineering_threshold_value": result.get("engineering_threshold_value"), "flags": flags}


def _fail_order_min_o(metrics: list[RunMetrics], selector: dict) -> dict:
    groups = {"first_to_fail": [], "second_to_fail": [], "not_failed": []}
    for m in metrics:
        if not matches(m.run, selector):
            continue
        for agent in _faulted(m):
            if agent.min_o is None:
                continue
            key = {1: "first_to_fail", 2: "second_to_fail"}.get(agent.fail_order, "not_failed" if agent.fail_order is None else "second_to_fail")
            groups[key].append(agent.min_o)
    return {key: {"n": len(values), "median": _median(values), "min": min(values) if values else None,
                  "max": max(values) if values else None, "values": values} for key, values in groups.items()}


def evaluate_comparison(spec: dict, metrics: list[RunMetrics], config: dict) -> dict:
    metric = spec["metric"]
    fail_value = spec.get("fail_value")
    if fail_value not in (None, "budget"):
        raise ValueError(f"{spec['id']}: unknown fail_value {fail_value!r}")
    if fail_value == "budget" and metric != "completion_seconds":
        raise ValueError(f"{spec['id']}: fail_value 'budget' applies to completion_seconds only")
    direction = spec.get("predicted_direction")
    if direction is not None and direction not in PREDICTED_DIRECTIONS:
        raise ValueError(f"{spec['id']}: predicted_direction must be one of {PREDICTED_DIRECTIONS}, not {direction!r}")
    if spec.get("family") == "confirmatory" and direction is None:
        raise ValueError(f"{spec['id']}: a confirmatory comparison needs predicted_direction")
    selector_a = {**(spec.get("runs") or {}), **spec["a"]}
    selector_b = {**(spec.get("runs") or {}), **spec["b"]}
    a, records_a = _values(metrics, selector_a, metric, fail_value, config)
    b, records_b = _values(metrics, selector_b, metric, fail_value, config)
    threshold = spec.get("engineering_threshold")
    result = {
        "id": spec["id"], "kind": "comparison", "family": spec.get("family"), "description": spec.get("description", ""),
        "metric": metric, "a": spec["a"], "b": spec["b"], "runs": spec.get("runs"), "direction_labels": spec.get("direction_labels"),
        "test": "Mann-Whitney U, two-sided, Monte Carlo permutation p-value",
        "engineering_threshold": threshold, "fail_value": fail_value, "records_a": records_a, "records_b": records_b,
        "excluded_a": [r["run_id"] for r in records_a if r["value"] is None],
        "excluded_b": [r["run_id"] for r in records_b if r["value"] is None],
        "fail_at_budget_a": sum(r["source"] == "budget" for r in records_a),
        "fail_at_budget_b": sum(r["source"] == "budget" for r in records_b),
    }
    result.update(_compare(a, b, threshold, config, direction))
    if "mechanism_prediction" in spec:  # S2 H2b'': direction predicted from the mechanism, tested two-sided
        result["mechanism_prediction"] = spec["mechanism_prediction"]
        result["observed_matches_mechanism_prediction"] = (None if result.get("observed_direction") is None
                                                           else result["observed_direction"] == spec["mechanism_prediction"])
    result["excluded_reasons"] = {name: [{"run_id": r["run_id"], "reason": r["source"]} for r in records if r["value"] is None]
                                  for name, records in (("a", records_a), ("b", records_b))}
    if spec.get("describe_fail_order"):
        # Descriptive only (not tested): each faulted agent's lowest O,
        # split by the order in which the faulted agents first failed.
        result["fail_order_min_o"] = {name: _fail_order_min_o(metrics, selector)
                                      for name, selector in (("a", selector_a), ("b", selector_b))}
    # Sensitivity analyses: the same comparison on a subset, reported next to
    # the primary result and never part of the Holm family.
    names = spec.get("sensitivity") or []
    if isinstance(names, str):
        names = [names]
    result["sensitivity"] = []
    for name in names:
        if name not in SENSITIVITY:
            raise ValueError(f"{spec['id']}: unknown sensitivity {name!r}")
        description, drop = SENSITIVITY[name]
        keep = lambda records: [float(r["value"]) for r in records if r["value"] is not None and not drop(r)]
        sens = _compare(keep(records_a), keep(records_b), threshold, config, direction)
        sens.update(name=name, description=description,
                    removed_a=sum(1 for r in records_a if r["value"] is not None and drop(r)),
                    removed_b=sum(1 for r in records_b if r["value"] is not None and drop(r)))
        result["sensitivity"].append(sens)
    return result


# Kinds whose confirmatory results enter the Holm family. The formal and S1
# configurations contain only "comparison".
CONFIRMATORY_KINDS = ("comparison", "proportion_comparison")


def evaluate_proportion_comparison(spec: dict, metrics: list[RunMetrics]) -> dict:
    """S2 H3a': the per-run outcome of a property predicate (e.g. the on-off
    agent quarantined) compared between two conditions: two-sided Fisher exact
    p-value, Newcombe hybrid score 95% interval of p_a - p_b, engineering
    threshold on the difference. Runs where the predicate is not evaluable
    are listed and left out of k/n."""
    direction = spec.get("predicted_direction")
    if direction not in PREDICTED_DIRECTIONS:
        raise ValueError(f"{spec['id']}: predicted_direction must be one of {PREDICTED_DIRECTIONS}, not {direction!r}")
    check = PROPERTIES[spec["predicate"]]
    groups = {}
    for name in ("a", "b"):
        selector = {**(spec.get("runs") or {}), **spec[name]}
        outcomes, not_evaluable = [], []
        for m in metrics:
            if not matches(m.run, selector):
                continue
            verdict, detail = check(m)
            if verdict is None:
                not_evaluable.append({"run_id": m.run.run_id, "reason": detail.get("not_evaluable", "not applicable")})
            else:
                outcomes.append({"run_id": m.run.run_id, "holds": bool(verdict)})
        groups[name] = (outcomes, not_evaluable)
    k_a, n_a = sum(o["holds"] for o in groups["a"][0]), len(groups["a"][0])
    k_b, n_b = sum(o["holds"] for o in groups["b"][0]), len(groups["b"][0])
    fisher = stats.fisher_exact(k_a, n_a, k_b, n_b)
    diff = stats.newcombe_difference(k_a, n_a, k_b, n_b)
    threshold = spec.get("engineering_threshold") or {}
    if threshold and threshold.get("type") != "absolute":
        raise ValueError(f"{spec['id']}: a proportion comparison takes an absolute threshold")
    threshold_value = float(threshold["value"]) if threshold else None
    exact_threshold = proportion_threshold_met(k_a, n_a, k_b, n_b, threshold["value"], direction) if threshold else None
    excludes = None
    if diff.ci_low is not None:
        if direction == "two_sided":
            excludes = diff.ci_high < 0 or diff.ci_low > 0
        else:
            excludes = diff.ci_high < 0 if direction == "a_lt_b" else diff.ci_low > 0
    return {"id": spec["id"], "kind": "proportion_comparison", "family": spec.get("family"), "description": spec.get("description", ""),
            "metric": spec["predicate"], "predicate": spec["predicate"], "a": spec["a"], "b": spec["b"], "runs": spec.get("runs"),
            "test": "Fisher exact, two-sided; Newcombe hybrid score 95% interval of p_a - p_b",
            "k_a": k_a, "n_a": n_a, "k_b": k_b, "n_b": n_b, "p_a": k_a / n_a if n_a else None, "p_b": k_b / n_b if n_b else None,
            "p_value": fisher.p_value, "fisher": asdict(fisher), "difference": asdict(diff),
            "engineering_threshold": threshold or None, "engineering_threshold_value": threshold_value,
            "predicted_direction": direction, "ci_excludes_zero_in_direction": excludes,
            "threshold_met_in_direction": exact_threshold,
            "threshold_comparison": "exact rational: k_a*n_b - k_b*n_a against threshold*n_a*n_b (review A10)",
            "observed_direction": observed_direction(diff.estimate), "direction_labels": spec.get("direction_labels"),
            "outcomes_a": groups["a"][0], "outcomes_b": groups["b"][0],
            "not_evaluable_a": groups["a"][1], "not_evaluable_b": groups["b"][1]}


def proportion_threshold_met(k_a: int, n_a: int, k_b: int, n_b: int, value, direction: str) -> bool | None:
    """The difference p_a - p_b reaches the threshold, compared exactly in
    rationals (review A10: 19/20 - 9/20 is 0.49999999999999994 in floats).
    Same semantics as threshold_met: a_gt_b: d >= t; a_lt_b: d <= -t;
    two_sided: |d| >= t."""
    from fractions import Fraction
    if not n_a or not n_b:
        return None
    t = Fraction(str(value))
    d = Fraction(k_a, n_a) - Fraction(k_b, n_b)
    if direction == "two_sided":
        return abs(d) >= t
    return d <= -t if direction == "a_lt_b" else d >= t


def proportion_decision(result: dict, holm_entry: dict, alpha: float) -> dict:
    """Same combined rule as confirmatory_decision, on the difference in
    proportions: (i) Holm-adjusted p < alpha, (ii) the Newcombe 95% interval
    excludes 0 in the predicted direction, (iii) the difference meets the
    engineering threshold in the predicted direction."""
    components = {
        "holm_p_below_alpha": None if holm_entry.get("missing") else bool(holm_entry["p_holm"] < alpha),
        "ci_excludes_zero_in_direction": result.get("ci_excludes_zero_in_direction"),
        "threshold_met_in_direction": result.get("threshold_met_in_direction"),
    }
    d = result["difference"]
    flags = []
    if holm_entry.get("missing"):
        flags.append("p-value not computable: entered the Holm family as p = 1 (family size unchanged)")
    for name, value in components.items():
        if value is None and name != "holm_p_below_alpha":
            flags.append(f"{name} not computable")
    return {"verdict": SUPPORTED if all(v is True for v in components.values()) else NOT_SUPPORTED,
            "predicted_direction": result.get("predicted_direction"), "observed_direction": result.get("observed_direction"),
            "observed_direction_label": (result.get("direction_labels") or {}).get(result.get("observed_direction"), result.get("observed_direction")),
            **components, "p_holm": holm_entry["p_holm"], "alpha": alpha, "effect": d["estimate"], "ci_low": d["ci_low"], "ci_high": d["ci_high"],
            "engineering_threshold_value": result.get("engineering_threshold_value"), "flags": flags}


def evaluate_s2_condition_summary(spec: dict, metrics: list[RunMetrics], config: dict | None = None) -> dict:
    """S2 descriptive values for every condition of the S2 condition table,
    grouped by condition_id (review A1); a condition without runs is listed
    and marked missing (review B12). No test."""
    table = (config or {}).get("s2_conditions") or {}
    groups = {cid: [] for cid in table}
    for m in metrics:
        if matches(m.run, spec.get("runs")) and m.run.condition_id is not None:
            groups.setdefault(m.run.condition_id, []).append(m)
    conditions = []
    by_agent = {cid: s2.condition_summary(groups.get(cid, []))["write_failed_by_agent"] for cid in spec.get("write_failed_by_agent_for") or []}
    for cid, selected in sorted(groups.items()):
        labels = table.get(cid) or {"scenario": selected[0].run.scenario, "mode": selected[0].run.mode, "variant": selected[0].run.variant}
        conditions.append({"condition_id": cid, "scenario": labels["scenario"], "mode": labels["mode"], "variant": labels["variant"],
                           **({"note": table[cid]["note"]} if cid in table and table[cid].get("note") else {}),
                           **s2.condition_summary(selected)})
    return {"id": spec["id"], "kind": "s2_condition_summary", "description": spec.get("description", ""), "runs": spec.get("runs"),
            "conditions": conditions, "write_failed_by_agent": by_agent, "test": "none (descriptive)"}


SENSITIVITY = {
    "exclude_fail": ("FAIL runs excluded", lambda r: r["outcome"] == "FAIL"),
    "exclude_first_task_lost": ("runs with first-task loss excluded", lambda r: r["first_task_lost"]),
}


def evaluate_reinclusion(spec: dict, metrics: list[RunMetrics]) -> dict:
    """Censored re-inclusion times: description only; the proportion
    re-included is compared with Fisher's exact test."""
    groups = {}
    for name in ("a", "b"):
        selector = {**(spec.get("runs") or {}), **spec[name]}
        times, censored, runs = [], 0, 0
        for m in metrics:
            if not matches(m.run, selector):
                continue
            for agent in _faulted(m):
                if agent.reinclusion_censored is None:
                    continue
                runs += 1
                if agent.reinclusion_censored:
                    censored += 1
                else:
                    times.append(agent.reinclusion_seconds)
        groups[name] = {"selector": selector, "label": spec[name], "observations": runs, "reincluded": len(times), "censored": censored,
                        "median_reincluded_seconds": _median(times), "min_seconds": min(times) if times else None,
                        "max_seconds": max(times) if times else None, "times": times}
    tested = spec.get("proportion_test", True)
    fisher = stats.fisher_exact(groups["a"]["reincluded"], groups["a"]["observations"], groups["b"]["reincluded"], groups["b"]["observations"]) if tested else None
    return {"id": spec["id"], "kind": "reinclusion", "description": spec.get("description", ""), "role": spec.get("role", ""),
            "groups": groups, "proportion_test": "Fisher exact, two-sided, re-included vs censored" if tested else "none (descriptive)",
            "fisher": asdict(fisher) if fisher else None, "note": "censored times are described, never tested"}


def evaluate_exploratory_penalty(spec: dict, metrics: list[RunMetrics]) -> dict:
    rows = []
    for m in metrics:
        if not matches(m.run, spec.get("runs")):
            continue
        for agent in m.agents.values():
            if not agent.honest:
                continue
            rows.append({"run_id": m.run.run_id, "mode": m.run.mode, "scenario": m.run.scenario, "agent": agent.agent,
                         "label": agent.label, "max_penalty": agent.max_penalty, "quarantine_margin": agent.quarantine_margin,
                         "operational_penalty_share": agent.operational_penalty_share})
    by_mode = {}
    for row in rows:
        by_mode.setdefault(row["mode"], []).append(row)
    summary = {}
    for mode, items in by_mode.items():
        margins = [r["quarantine_margin"] for r in items if r["quarantine_margin"] is not None]
        shares = [r["operational_penalty_share"] for r in items if r["operational_penalty_share"] is not None]
        summary[mode] = {"agent_runs": len(items), "with_penalty_sample": len(margins), "min_margin": min(margins) if margins else None,
                         "median_margin": _median(margins), "median_operational_share": _median(shares)}
    return {"id": spec["id"], "kind": "exploratory_penalty", "description": spec.get("description", ""), "rows": rows, "summary": summary,
            "note": "exploratory; no hypothesis test"}


def _median(values):
    values = sorted(v for v in values if v is not None)
    if not values:
        return None
    mid = len(values) // 2
    return values[mid] if len(values) % 2 else (values[mid - 1] + values[mid]) / 2


def fault_schedule_checks(metrics: list[RunMetrics], spec: dict) -> dict:
    """Design check, manipulation check and descriptive window timeouts.

    design: runs of spec.design_rule.scenario whose fault window is shorter
    than min_lease_periods x lease_seconds (a schedule error).
    manipulation: share of the selected runs (the ablation) in which every
    faulted agent saw >= min_window_timeouts_per_faulted_agent timeouts
    caused by the window; reported, never used to exclude a run.
    descriptive: window timeouts per faulted agent by failure order for
    every other run with a fault (the full model in particular)."""
    design = spec.get("design_rule") or {}
    lease = float(spec.get("lease_seconds", 2))
    minimum_window = float(design.get("min_lease_periods", 3)) * lease
    check = spec.get("manipulation_check") or {}
    minimum = int(check.get("min_window_timeouts_per_faulted_agent", 3))
    design_rows, check_rows, descriptive = [], [], []
    for m in metrics:
        if m.run.fault is None:
            continue
        window = (m.run.fault.end - m.run.fault.start).total_seconds()
        if design.get("scenario") and m.run.scenario == design["scenario"]:
            design_rows.append({"run_id": m.run.run_id, "variant": m.run.variant, "window_seconds": window, "meets": window >= minimum_window - 1e-9})
        counts = {a.agent: a.window_timeouts for a in _faulted(m)}
        by_order = {a.fail_order: a.window_timeouts for a in _faulted(m) if a.fail_order}
        row = {"run_id": m.run.run_id, "scenario": m.run.scenario, "mode": m.run.mode, "variant": m.run.variant,
               "window_timeouts": counts, "first_to_fail": by_order.get(1), "second_to_fail": by_order.get(2),
               "all_at_least_minimum": all((v or 0) >= minimum for v in counts.values()) if counts else None}
        (check_rows if check.get("runs") and matches(m.run, check["runs"]) else descriptive).append(row)
    passing = sum(1 for r in check_rows if r["all_at_least_minimum"])
    return {"spec": spec, "minimum_window_seconds": minimum_window,
            "design": {"runs": design_rows, "violations": [r["run_id"] for r in design_rows if not r["meets"]]},
            "manipulation_check": {"runs": check_rows, "passing": passing, "total": len(check_rows),
                                   "share": passing / len(check_rows) if check_rows else None,
                                   "below": [r["run_id"] for r in check_rows if not r["all_at_least_minimum"]]},
            "descriptive": descriptive}


def evaluate(config: dict, runs: list[Run]) -> dict:
    # S2 only (a configuration with a condition table): input checks that
    # raise S2AnalysisError and stop the analysis; never caught here.
    s2_inputs = s2.validate_inputs(config, runs) if "s2_conditions" in config else None
    metrics = compute_metrics(runs, config)
    results = []
    for spec in config["hypotheses"]:
        kind = spec["kind"]
        if kind == "property":
            results.append(evaluate_property(spec, metrics))
        elif kind == "comparison":
            results.append(evaluate_comparison(spec, metrics, config))
        elif kind == "reinclusion":
            results.append(evaluate_reinclusion(spec, metrics))
        elif kind == "exploratory_penalty":
            results.append(evaluate_exploratory_penalty(spec, metrics))
        elif kind == "descriptive_by_mode":
            results.append(evaluate_descriptive_by_mode(spec, metrics))
        elif kind == "proportion_comparison":
            results.append(evaluate_proportion_comparison(spec, metrics))
        elif kind == "s2_condition_summary":
            results.append(evaluate_s2_condition_summary(spec, metrics, config))
        else:
            raise ValueError(f"unknown hypothesis kind {kind!r}")
    # The confirmatory family is fixed by the configuration: a comparison
    # without a p-value enters Holm as p = 1 and is flagged, never dropped.
    alpha = float(config.get("alpha", stats.ALPHA))
    family = {r["id"]: r["p_value"] for r in results if r["kind"] in CONFIRMATORY_KINDS and r.get("family") == "confirmatory"}
    adjusted = stats.holm(family, alpha=alpha)
    decisions = []
    for r in results:
        if r["id"] in adjusted:
            r["holm"] = adjusted[r["id"]]
            decide = proportion_decision if r["kind"] == "proportion_comparison" else confirmatory_decision
            r["decision"] = decide(r, adjusted[r["id"]], alpha)
            if s2_inputs is not None and s2_inputs.get("het_executable") is False and r["id"] in (config.get("s2_het_dependent") or []):
                # Section 9 fallback: no calibrated HET rate met the lease constraints; the comparison was not executed.
                r["decision"].update(verdict="NOT_EXECUTED", flags=r["decision"]["flags"] + ["HET not executable: no calibrated rate met the lease constraints"])
            decisions.append({"id": r["id"], "metric": r["metric"], **r["decision"]})
    trace_gaps = [{"run_id": m.run.run_id, "mode": m.run.mode, "scenario": m.run.scenario, "variant": m.run.variant, "agent": a.agent,
                   "records_without_s": a.s_missing_records, "records_without_o": a.o_missing_records}
                  for m in metrics for a in m.agents.values() if a.s_missing_records or a.o_missing_records]
    discrepancies = [{"run_id": m.run.run_id, "agent": a.agent, "deprioritized_rounds": a.deprioritized_rounds,
                      "checkpoint_deprioritized": a.checkpoint_deprioritized_entries, "events_quarantined": a.quarantined,
                      "checkpoint_quarantined": a.checkpoint_quarantined, "checkpoint_capped": a.checkpoint_capped}
                     for m in metrics for a in m.agents.values() if a.source_discrepancy]
    quality = []
    for m in metrics:
        loss = m.first_task_loss
        if loss is None:
            continue
        quality.append({"run_id": m.run.run_id, "outcome": m.run.outcome, "mode": m.run.mode, "scenario": m.run.scenario,
                        "variant": m.run.variant, "first_task_lost": loss.occurred, "agents": loss.agents,
                        "tasks": [{"agent": t.agent, "chunk": t.chunk, "attempt": t.attempt} for t in loss.lost],
                        "lost_wait_seconds": loss.lost_wait_seconds, "extra_delay_seconds": loss.extra_delay_seconds,
                        "source": loss.source})
    detection = {}
    for m in metrics:
        sn = m.shared_network
        if sn is None or sn.triggered is None:
            continue
        group = detection.setdefault(f"{m.run.scenario} | {m.run.mode} | {m.run.variant}",
                                     {"scenario": m.run.scenario, "mode": m.run.mode, "variant": m.run.variant, "runs": 0, "triggered": 0,
                                      "checkpoint_disagreements": 0, "first_degraded_seconds": [], "detection_delay_seconds": []})
        group["runs"] += 1
        group["triggered"] += int(sn.triggered)
        group["checkpoint_disagreements"] += int(sn.disagrees_with_checkpoint)
        if sn.first_degraded_seconds is not None:
            group["first_degraded_seconds"].append(sn.first_degraded_seconds)
        if m.detection_delay_seconds is not None:
            group["detection_delay_seconds"].append(m.detection_delay_seconds)
    failures = {}
    for m in metrics:
        key = f"{m.run.scenario} | {m.run.mode} | {m.run.variant}"
        g = failures.setdefault(key, {"scenario": m.run.scenario, "mode": m.run.mode, "variant": m.run.variant, "runs": 0, "fail": 0,
                                      "failure_reasons": {}, "runs_with_exhausted_chunk": 0, "exhausted_chunks": 0,
                                      "runs_with_late_result_for_failed_chunk": 0, "output_mismatch_runs": 0, "output_checked_runs": 0})
        g["runs"] += 1
        if m.run.outcome == "FAIL":
            g["fail"] += 1
            reason = m.run.failure_reason or "unspecified"
            g["failure_reasons"][reason] = g["failure_reasons"].get(reason, 0) + 1
        r = m.retries
        if r is not None:
            g["exhausted_chunks"] += r.max_attempt_failures or 0
            g["runs_with_exhausted_chunk"] += int(bool(r.max_attempt_failures))
            g["runs_with_late_result_for_failed_chunk"] += int(r.late_results_for_failed_chunks > 0)
        if m.run.received_matches_source is not None:
            g["output_checked_runs"] += 1
            g["output_mismatch_runs"] += int(not m.run.received_matches_source)
    schedule = fault_schedule_checks(metrics, config.get("fault_schedule") or {})
    # A repetition must not be replaced by a rerun: two runs of the same
    # condition and repetition are reported (all of them stay in the data).
    # Runs of one campaign share a parent directory; separate batches may
    # reuse repetition numbers.
    seen = {}
    for r in runs:
        if r.repetition is not None:
            seen.setdefault((str(Path(r.directory).parent), r.mode, r.scenario, r.variant, r.repetition), []).append(r.run_id)
    replicate_conflicts = [{"batch": k[0], "mode": k[1], "scenario": k[2], "variant": k[3], "repetition": k[4], "run_ids": v}
                           for k, v in sorted(seen.items(), key=lambda kv: str(kv[0])) if len(v) > 1]
    incomplete = [{"run_id": r.run_id, "directory": str(r.directory), "reason": r.incomplete_reason, "mode": r.mode, "scenario": r.scenario} for r in runs if not r.valid]
    if s2_inputs is not None and s2_inputs.get("het_executable") is False:
        for r in results:
            if r["id"] in (config.get("s2_het_dependent") or []):
                r["not_executed"] = "HET not executable: no calibrated rate met the lease constraints (section 9)"
    extra = {"s2_input_checks": s2_inputs} if s2_inputs is not None else {}
    return {**extra, "runs_total": len(runs), "runs_valid": sum(r.valid for r in runs), "runs_pass": sum(r.outcome == "PASS" for r in runs),
            "runs_fail": sum(r.outcome == "FAIL" for r in runs), "runs_incomplete": len(incomplete), "incomplete": incomplete,
            "evidence_errors": sum(1 for r in incomplete if (r["reason"] or "").startswith(EVIDENCE_ERROR_PREFIX)),
            "budget_mismatches": sum(1 for r in incomplete if (r["reason"] or "").startswith(BUDGET_MISMATCH)),
            "holm_family": sorted(family), "holm_family_size": len(family),
            "holm_missing": sorted(name for name, p in family.items() if p is None),
            "confirmatory_decisions": decisions, "trace_gaps": trace_gaps, "results": results, "source_discrepancies": discrepancies,
            "data_quality": {"first_task_loss": quality, "first_task_lost_runs": sum(q["first_task_lost"] for q in quality),
                             "policy": config.get("data_quality", {})},
            "failures": sorted(failures.values(), key=lambda g: (g["scenario"], g["mode"], g["variant"])),
            "fault_schedule": schedule, "replicate_conflicts": replicate_conflicts,
            "shared_network_detection": sorted(detection.values(), key=lambda g: (g["scenario"], g["mode"], g["variant"])), "metrics": metrics}
