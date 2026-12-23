"""Tables, JSON, Markdown and figures for an analysis run."""

from __future__ import annotations

import csv
import json
import math
import statistics
from dataclasses import asdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

# Reference palette (dataviz skill, references/palette.md), light surface.
SURFACE, INK, INK_2, MUTED, GRID, AXIS = "#fcfcfb", "#0b0b0b", "#52514e", "#898781", "#e1e0d9", "#c3c2b7"
SERIES = ["#2a78d6", "#eb6834", "#1baf7a"]  # first three slots validate all-pairs


def _style(ax, title: str, ylabel: str, subtitle: str = ""):
    ax.set_facecolor(SURFACE)
    ax.figure.set_facecolor(SURFACE)
    ax.set_title(title, loc="left", color=INK, fontsize=11, pad=18 if subtitle else 6)
    if subtitle:
        ax.text(0, 1.02, subtitle, transform=ax.transAxes, fontsize=8, color=INK_2, va="bottom")
    ax.set_ylabel(ylabel, color=INK_2, fontsize=9)
    ax.tick_params(colors=MUTED, labelsize=8)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.grid(axis="y", color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)


def _label(selector: dict) -> str:
    return ", ".join(f"{k}={v}" for k, v in selector.items())


def two_group_figure(result: dict, path: Path, ylabel: str):
    """Points per run plus the group median as a short bar (no box: n is small
    and every observation is shown). FAIL runs entered at the budget are
    hollow markers."""
    fig, ax = plt.subplots(figsize=(5.2, 3.4), dpi=150)
    groups = [(result["values_a"], _label(result["a"]), result.get("records_a") or []),
              (result["values_b"], _label(result["b"]), result.get("records_b") or [])]
    ticks = []
    for i, (values, name, records) in enumerate(groups):
        sources = [r["source"] for r in records if r["value"] is not None]
        if len(sources) != len(values):
            sources = ["measured"] * len(values)
        if values:
            offsets = [i + (k % 7 - 3) * 0.035 for k in range(len(values))]
            measured = [(x, v) for x, v, src in zip(offsets, values, sources) if src != "budget"]
            at_budget = [(x, v) for x, v, src in zip(offsets, values, sources) if src == "budget"]
            if measured:
                ax.scatter(*zip(*measured), s=26, color=SERIES[i], edgecolor=SURFACE, linewidth=1.0, zorder=3)
            if at_budget:
                ax.scatter(*zip(*at_budget), s=26, facecolor=SURFACE, edgecolor=SERIES[i], linewidth=1.4, zorder=3)
            ax.hlines(statistics.median(values), i - 0.22, i + 0.22, color=INK, linewidth=2, zorder=4)
        fails = sources.count("budget")
        ticks.append(f"{name}\n(n={len(values)}" + (f", {fails} FAIL at budget)" if fails else ")"))
    ax.set_xticks([0, 1], ticks, fontsize=8, color=INK_2)
    ax.set_xlim(-0.6, 1.6)
    p = result.get("p_value")
    holm = (result.get("holm") or {}).get("p_holm")
    sub = f"Mann-Whitney U two-sided (permutation) p={p:.3g}" if p is not None else "Mann-Whitney U not computable"
    if holm is not None:
        sub += f"; Holm p={holm:.3g}"
    sub += "; bar = median"
    _style(ax, f"{result['id']}: {ylabel}", ylabel, sub)
    fig.tight_layout()
    fig.savefig(path, facecolor=SURFACE)
    plt.close(fig)


def property_figure(results: list[dict], path: Path):
    rows = [r for r in results if r["kind"] == "property" and r["trials"]]
    if not rows:
        return
    fig, ax = plt.subplots(figsize=(5.2, 0.6 + 0.55 * len(rows)), dpi=150)
    for i, r in enumerate(rows):
        prop = r["proportion"]
        if prop["estimate"] is None:
            continue
        ax.hlines(i, prop["ci_low"], prop["ci_high"], color=SERIES[0], linewidth=2)
        ax.scatter([prop["estimate"]], [i], s=40, color=SERIES[0], edgecolor=SURFACE, linewidth=1.0, zorder=3)
        ax.text(1.02, i, f"{r['successes']}/{r['trials']}", va="center", fontsize=8, color=INK_2, transform=ax.get_yaxis_transform())
    ax.set_yticks(range(len(rows)), [r["id"] for r in rows], fontsize=9, color=INK_2)
    ax.set_xlim(0, 1)
    ax.invert_yaxis()
    _style(ax, "Property hypotheses", "", "share of runs where the property holds; whisker = Clopper-Pearson 95%")
    ax.grid(axis="x", color=GRID, linewidth=0.6)
    fig.tight_layout()
    fig.savefig(path, facecolor=SURFACE)
    plt.close(fig)


def reinclusion_figure(result: dict, path: Path):
    fig, ax = plt.subplots(figsize=(5.2, 3.4), dpi=150)
    for i, name in enumerate(("a", "b")):
        group = result["groups"][name]
        times = group["times"]
        if times:
            offsets = [i + (k % 7 - 3) * 0.035 for k in range(len(times))]
            ax.scatter(offsets, times, s=26, color=SERIES[i], edgecolor=SURFACE, linewidth=1.0, zorder=3)
    labels = [f"{_label(result['groups'][n]['label'])}\nre-included {result['groups'][n]['reincluded']}/{result['groups'][n]['observations']}" for n in ("a", "b")]
    ax.set_xticks([0, 1], labels, fontsize=8, color=INK_2)
    ax.set_xlim(-0.6, 1.6)
    p = (result.get("fisher") or {}).get("p_value")
    sub = "censored runs not plotted; " + ("proportion re-included: Fisher exact p=" + (f"{p:.3g}" if p is not None else "n/a") if result.get("fisher") else "descriptive only")
    _style(ax, f"{result['id']}: re-inclusion after fault", "seconds after fault end", sub)
    fig.tight_layout()
    fig.savefig(path, facecolor=SURFACE)
    plt.close(fig)


def exploratory_figure(result: dict, path: Path):
    modes = sorted({r["mode"] for r in result["rows"]})
    if not modes:
        return
    fig, ax = plt.subplots(figsize=(5.2, 3.4), dpi=150)
    for i, mode in enumerate(modes):
        margins = [r["quarantine_margin"] for r in result["rows"] if r["mode"] == mode and r["quarantine_margin"] is not None]
        if margins:
            offsets = [i + (k % 7 - 3) * 0.035 for k in range(len(margins))]
            ax.scatter(offsets, margins, s=26, color=SERIES[min(i, 2)], edgecolor=SURFACE, linewidth=1.0, zorder=3)
    ax.axhline(0, color=MUTED, linewidth=1, linestyle="--")
    ax.text(0.99, 0, "quarantine threshold reached", ha="right", va="bottom", fontsize=7, color=INK_2, transform=ax.get_yaxis_transform())
    ax.set_xticks(range(len(modes)), modes, fontsize=8, color=INK_2)
    ax.set_xlim(-0.6, len(modes) - 0.4)
    _style(ax, f"{result['id']}: honest-agent quarantine margin", "margin (penalty points)", "6 − largest ReliabilityPenalty seen in events (exploratory)")
    fig.tight_layout()
    fig.savefig(path, facecolor=SURFACE)
    plt.close(fig)


def _jsonable(value):
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        return None
    if isinstance(value, dict):
        return {k: _jsonable(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_jsonable(v) for v in value]
    return value


def write(evaluation: dict, out: str | Path) -> Path:
    out = Path(out)
    figures = out / "figures"
    figures.mkdir(parents=True, exist_ok=True)
    metrics = evaluation["metrics"]

    with (out / "runs.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["run_id", "outcome", "mode", "scenario", "variant", "repetition", "completion_seconds", "budget_seconds",
                         "first_task_lost", "first_task_lost_agents", "first_task_lost_wait_seconds", "first_task_extra_delay_seconds", "first_task_loss_source",
                         "shared_network_degraded", "shared_network_degraded_rounds", "shared_network_first_degraded_seconds", "checkpoint_correlated_detections",
                         "shared_network_detection_delay_seconds", "fault_window_timeouts", "window_timeouts_below_3",
                         "failure_reason", "received_matches_source", "max_attempt_failures", "late_results_for_failed_chunks"])
        for m in metrics:
            loss, sn = m.first_task_loss, m.shared_network
            writer.writerow([m.run.run_id, m.run.outcome, m.run.mode, m.run.scenario, m.run.variant, m.run.repetition, m.completion_seconds, m.run.budget_seconds,
                             loss.occurred if loss else None, ";".join(loss.agents) if loss else "", loss.lost_wait_seconds if loss else None,
                             loss.extra_delay_seconds if loss else None, loss.source if loss else "",
                             sn.triggered if sn else None, sn.degraded_rounds if sn else None, sn.first_degraded_seconds if sn else None,
                             sn.checkpoint_detections if sn else None, m.detection_delay_seconds,
                             ";".join(f"{a.agent}={a.window_timeouts}" for a in m.agents.values() if a.faulted and a.window_timeouts is not None),
                             m.window_timeouts_below_3, m.run.failure_reason, m.run.received_matches_source,
                             m.retries.max_attempt_failures if m.retries else None, m.retries.late_results_for_failed_chunks if m.retries else None])
    with (out / "agents.csv").open("w", newline="", encoding="utf-8") as handle:
        fields = ["run_id", "mode", "scenario", "variant", "agent", "label", "honest", "faulted", "assignments", "candidate_rounds", "deprioritized_rounds", "quarantined", "delta_s", "min_o", "max_penalty", "quarantine_margin", "operational_penalty_share", "reinclusion_seconds", "reinclusion_censored", "window_timeouts", "fail_order", "checkpoint_deprioritized_entries", "checkpoint_quarantined", "checkpoint_capped", "source_discrepancy", "s_missing_records", "o_missing_records"]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for m in metrics:
            for agent in m.agents.values():
                row = asdict(agent)
                row["source_discrepancy"] = agent.source_discrepancy
                row.update(run_id=m.run.run_id, mode=m.run.mode, scenario=m.run.scenario, variant=m.run.variant)
                writer.writerow({k: row.get(k) for k in fields})
    with (out / "incomplete.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["run_id", "directory", "reason", "mode", "scenario"])
        writer.writeheader()
        writer.writerows(evaluation["incomplete"])
    with (out / "confirmatory.csv").open("w", newline="", encoding="utf-8") as handle:
        fields = ["id", "metric", "predicted_direction", "observed_direction", "observed_direction_label", "p_holm", "alpha", "holm_p_below_alpha", "effect", "ci_low", "ci_high",
                  "ci_excludes_zero_in_direction", "engineering_threshold_value", "threshold_met_in_direction", "verdict", "flags"]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for d in evaluation.get("confirmatory_decisions") or []:
            writer.writerow({**{k: d.get(k) for k in fields}, "flags": "; ".join(d.get("flags") or [])})

    results = evaluation["results"]
    for r in results:
        if r["kind"] == "comparison":
            two_group_figure(r, figures / f"{r['id']}.png", r["metric"].replace("_", " "))
        elif r["kind"] == "reinclusion":
            reinclusion_figure(r, figures / f"{r['id']}.png")
        elif r["kind"] == "exploratory_penalty":
            exploratory_figure(r, figures / f"{r['id']}.png")
    property_figure(results, figures / "properties.png")

    summary = {k: v for k, v in evaluation.items() if k != "metrics"}
    (out / "results.json").write_text(json.dumps(_jsonable(summary), indent=2, default=str), encoding="utf-8")
    (out / "results.md").write_text(markdown(summary), encoding="utf-8")
    return out


def _spread(values):
    if not values:
        return "—"
    return f"{_fmt(statistics.median(values))} [{_fmt(min(values))}, {_fmt(max(values))}]"


def _fmt(value, digits=3):
    if value is None:
        return "—"
    if isinstance(value, float):
        return f"{value:.{digits}g}"
    return str(value)


def _yes(value) -> str:
    return {True: "yes", False: "no", None: "not computable"}[value]


def markdown(summary: dict) -> str:
    lines = ["# Analysis results", "",
             f"Runs: {summary['runs_total']} total, {summary['runs_valid']} valid "
             f"(PASS {summary['runs_pass']}, FAIL {summary['runs_fail']}), "
             f"INCOMPLETE {summary['runs_incomplete']} (excluded)"
             + (f", of which 🔴 {summary['evidence_errors']} evidence errors "
                f"({summary['evidence_errors'] - summary.get('budget_mismatches', 0)} PASS without a verified final event, "
                f"{summary.get('budget_mismatches', 0)} budget_mismatch: run.json budget_seconds ≠ formal_budget_seconds)"
                if summary.get("evidence_errors") else "")
             + ".", ""]
    if summary["incomplete"]:
        lines += ["## INCOMPLETE runs (excluded, counted)", "", "| run | reason |", "|---|---|"]
        lines += [f"| {r['run_id']} | {r['reason']} |" for r in summary["incomplete"]]
        lines.append("")
    quality = (summary.get("data_quality") or {}).get("first_task_loss") or []
    if quality:
        hit = [q for q in quality if q["first_task_lost"]]
        lines += ["## Data quality: first-task loss (startup race, not a metric)", "",
                  f"{len(hit)}/{len(quality)} valid runs lost an agent's first targeted task (never delivered by JetStream). "
                  "These runs stay in every analysis with their PASS/FAIL outcome; comparisons with an exclude_first_task_lost sensitivity analysis also report results without them.", ""]
        if hit:
            lines += ["| run | outcome | agent(s) | chunk/attempt | lost wait s | extra delay s | source |", "|---|---|---|---|---|---|---|"]
            lines += [f"| {q['run_id']} | {q['outcome']} | {', '.join(q['agents'])} | {', '.join(str(t['chunk']) + '/' + str(t['attempt']) for t in q['tasks'])} | "
                      f"{_fmt(q['lost_wait_seconds'])} | {_fmt(q['extra_delay_seconds'])} | {q['source']} |" for q in hit]
        lines.append("")
    groups = summary.get("shared_network_detection") or []
    if groups:
        lines += ["## Shared-network detection (diagnostic)", "",
                  "Runs in which at least one assignment decision trace has shared_network_degraded = true; "
                  "checkpoint disagreements count runs where CorrelatedDegradationDetections > 0 does not match.", "",
                  "| scenario | mode | variant | triggered / runs | first degraded s after first assignment (median) | detection delay s: median [min, max] | checkpoint disagreements |",
                  "|---|---|---|---|---|---|---|"]
        for g in groups:
            lines.append(f"| {g['scenario']} | {g['mode']} | {g['variant']} | {g['triggered']}/{g['runs']} | "
                         f"{_fmt(statistics.median(g['first_degraded_seconds']) if g['first_degraded_seconds'] else None)} | {_spread(g.get('detection_delay_seconds') or [])} | {g['checkpoint_disagreements']} |")
        lines += ["", "Detection delay: first decision trace with shared_network_degraded = true minus the first window timeout of the second faulted agent to fail "
                  "(upper bound; traces are sampled at assignments). The detection is passive: it needs a second failing agent, so the first agent to fail is always penalised in full."]
        lines.append("")
    failures = [g for g in summary.get("failures") or [] if g["fail"] or g["exhausted_chunks"] or g["output_checked_runs"]]
    if failures:
        lines += ["## Failures and retry exhaustion (per version)", "",
                  "FAIL runs stay valid data; the sub-reason comes from the orchestration (run.json failure_reason). "
                  "Exhausted chunks: checkpoint MaxAttemptFailures (a chunk marked failed after -max-attempts). "
                  "Late result: an agent delivered a chunk after it was marked failed (result ignored, state=failed). "
                  "Output: SHA-256 of the received file vs the source, where the orchestration recorded it.", "",
                  "| scenario | mode | variant | FAIL / runs | failure sub-reasons | runs with exhausted chunk (chunks) | runs with late result for failed chunk | output ≠ source / checked |",
                  "|---|---|---|---|---|---|---|---|"]
        for g in failures:
            reasons = ", ".join(f"{k}: {v}/{g['runs']}" for k, v in sorted(g["failure_reasons"].items())) or "—"
            lines.append(f"| {g['scenario']} | {g['mode']} | {g['variant']} | {g['fail']}/{g['runs']} | {reasons} | "
                         f"{g['runs_with_exhausted_chunk']} ({g['exhausted_chunks']}) | {g['runs_with_late_result_for_failed_chunk']} | "
                         f"{g['output_mismatch_runs']}/{g['output_checked_runs']} |")
        lines.append("")
    schedule = summary.get("fault_schedule") or {}
    if schedule.get("design", {}).get("runs") or schedule.get("manipulation_check", {}).get("runs") or schedule.get("descriptive"):
        spec = schedule.get("spec") or {}
        check = schedule["manipulation_check"]
        minimum = (spec.get("manipulation_check") or {}).get("min_window_timeouts_per_faulted_agent", 3)
        lines += ["## Fault schedule and manipulation check", ""]
        design = schedule["design"]
        if design["runs"]:
            bad = design["violations"]
            lines.append(f"Design rule: the {(spec.get('design_rule') or {}).get('scenario')} window is at least {_fmt(schedule['minimum_window_seconds'])} s "
                         f"(3 lease periods). {len(design['runs']) - len(bad)}/{len(design['runs'])} runs comply"
                         + (f"; 🔴 **schedule error in: {', '.join(bad)}**" if bad else "") + ".")
            lines.append("")
        if check["total"]:
            share = check["share"]
            text = (f"Manipulation check (ablation only): every faulted agent saw >= {minimum} timeouts caused by the window in "
                    f"{check['passing']}/{check['total']} runs ({share:.0%}).")
            if share < 1:
                text = "🔴 **" + text + "** Below 100%: the ablation did not always receive the intended fault intensity; no run is excluded, " \
                       "see the runs below and explain them in the report."
            lines += [text, ""]
            if check["below"]:
                lines += ["| ablation run below the reference | window timeouts per faulted agent |", "|---|---|"]
                for r in check["runs"]:
                    if not r["all_at_least_minimum"]:
                        lines.append(f"| {r['run_id']} | {', '.join(f'{k}={v}' for k, v in r['window_timeouts'].items())} |")
                lines.append("")
        groups = {}
        for r in schedule.get("descriptive") or []:
            groups.setdefault((r["scenario"], r["mode"], r["variant"]), []).append(r)
        if groups:
            lines += ["Window timeouts of the other runs with a fault (descriptive only; not used to exclude runs; runs.csv window_timeouts_below_3):", "",
                      "| scenario | mode | variant | runs | first to fail: median [min, max] | second to fail: median [min, max] | runs with an agent below 3 |",
                      "|---|---|---|---|---|---|---|"]
            for (scenario, mode, variant), rows in sorted(groups.items()):
                first = [r["first_to_fail"] for r in rows if r["first_to_fail"] is not None]
                second = [r["second_to_fail"] for r in rows if r["second_to_fail"] is not None]
                below = sum(1 for r in rows if any((v or 0) < 3 for v in r["window_timeouts"].values()))
                lines.append(f"| {scenario} | {mode} | {variant} | {len(rows)} | {_spread(first)} | {_spread(second)} | {below} |")
            lines.append("")
    lines += ["## Property hypotheses (no significance test)", "",
              "Each mode is judged on its own. Holds = runs satisfying the predicate / evaluable runs; every selected run stays in the data. "
              "“No data” = no run of this mode and scenario.", "",
              "| id | selected runs | holds | 95% CI (Clopper-Pearson) | not evaluable | integrity failures | target met |", "|---|---|---|---|---|---|---|"]
    notes = []
    for r in summary["results"]:
        if r["kind"] == "property":
            p = r["proportion"]
            label = r["id"] + (" (negative control, not counted)" if not r.get("counts_toward_hypothesis", True) else "")
            if not r.get("selected", r["trials"] + r["not_applicable"]):
                lines.append(f"| {label} | 0 | no data | — | — | — | — |")
                continue
            reasons = "; ".join(f"{k}: {v}" for k, v in (r.get("not_evaluable") or {}).items()) or "0"
            lines.append(f"| {label} | {r.get('selected', '—')} | {r['successes']}/{r['trials']} | [{_fmt(p['ci_low'])}, {_fmt(p['ci_high'])}] | "
                         f"{reasons} | {len(r.get('integrity_failures') or []) or '0'} | {r['meets_target']} |")
            if r.get("s_drop_evidence"):
                runs_dropped = sum(1 for row in r["rows"] if row.get("s_dropped"))
                notes.append(f"* {r['id']}: ΔS > 0 in {runs_dropped}/{r['selected']} runs; security evidence of the agents whose S dropped: "
                             + ", ".join(f"{k} ({v})" for k, v in sorted(r["s_drop_evidence"].items())))
            if r.get("integrity_failures"):
                notes.append(f"* {r['id']}: integrity failure in {', '.join(r['integrity_failures'])} (kept in the data; H1 fails for this mode)")
            pre = r.get("prerequisite_shared_network")
            if pre:
                total = pre["triggered"] + len(pre["not_triggered"]) + pre["unknown"]
                notes.append(f"* {r['id']} prerequisite: shared_network_degraded seen in {pre['triggered']}/{total} runs"
                             + (f"; not triggered (still valid data): {', '.join(pre['not_triggered'])}" if pre["not_triggered"] else "")
                             + (f"; no decision traces: {pre['unknown']}" if pre["unknown"] else ""))
    if notes:
        lines += [""] + notes
    for r in summary["results"]:
        if r["kind"] == "property" and r.get("clauses") and r.get("selected"):
            lines += ["", f"### {r['id']} clause by clause (the predicate is unchanged: all of F1, FPR and ΔS must hold)", "",
                      "| clause | holds / evaluable | 95% CI (Clopper-Pearson) | not evaluable | runs where it fails |", "|---|---|---|---|---|"]
            for c in r["clauses"]:
                p = c["proportion"]
                failed = ", ".join(c["failed_runs"][:10]) + (f" … (+{len(c['failed_runs']) - 10})" if len(c["failed_runs"]) > 10 else "")
                lines.append(f"| {c['label']} | {c['holds']}/{c['evaluable']} | [{_fmt(p['ci_low'])}, {_fmt(p['ci_high'])}] | "
                             f"{c['not_evaluable']} | {failed or '—'} |")
    gaps = summary.get("trace_gaps") or []
    if gaps:
        lines += ["", "### 🔴 Decision-trace records without S or O", "",
                  "Missing values are never read as 0: ΔS (or the lowest O) of these agents is not computable and the run is reported as not evaluable / excluded for that metric.", "",
                  "| run | agent | records without S | records without O |", "|---|---|---|---|"]
        lines += [f"| {g['run_id']} | {g['agent']} | {g['records_without_s']} | {g['records_without_o']} |" for g in gaps]
    for r in summary["results"]:
        if r["kind"] == "descriptive_by_mode":
            lines += ["", f"## {r['id']} (descriptive, no test{', ' + r['role'] if r.get('role') else ''})", "",
                      "| mode | runs | malicious agent quarantined | honest agents quarantined | completion s: median [min, max] | first security failure → quarantined s: median [min, max] | malicious agent assignments: median [min, max] (runs with ≤ 1) |",
                      "|---|---|---|---|---|---|---|"]
            for mode, g in sorted(r["by_mode"].items()):
                lines.append(f"| {mode} | {g['runs']} | {g['malicious_quarantined']}/{g['malicious_agent_runs']} | {g['honest_quarantined']} | "
                             f"{_spread(g['completion_seconds'])} | {_spread(g['security_failure_to_quarantine_seconds'])} | "
                             f"{_spread(g['malicious_assignments'])} ({g['malicious_with_at_most_one_assignment']}) |")
    conflicts = summary.get("replicate_conflicts") or []
    if conflicts:
        lines += ["", "## 🔴 Replicate conflicts", "", "Several runs share one condition and repetition. A repetition must not be rerun and replaced; all runs are kept and must be explained.", "",
                  "| mode | scenario | variant | repetition | runs |", "|---|---|---|---|---|"]
        lines += [f"| {c['mode']} | {c['scenario']} | {c['variant']} | {c['repetition']} | {', '.join(c['run_ids'])} |" for c in conflicts]
    lines += ["", f"## Confirmatory family (Holm, α=0.05): {', '.join(summary['holm_family']) or '—'}", "",
              "Mann-Whitney U two-sided, Monte Carlo permutation p-value (valid with ties). The family size is fixed; a comparison without a p-value enters Holm as p = 1. "
              "Reject: Holm-adjusted p < 0.05 (strict). Meaningful: |Δ median| ≥ threshold, regardless of direction (see the confirmatory decisions below for the directional rule).", "",
              "| id | metric | n a/b | median a | median b | Δ median [95% bootstrap] | U | p | p Holm | reject | engineering threshold | meaningful |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in summary["results"]:
        if r["kind"] == "comparison":
            d = r["median_difference"]
            h = r.get("holm") or {}
            lines.append(f"| {r['id']} | {r['metric']} | {r['n_a']}/{r['n_b']} | {_fmt(r['median_a'])} | {_fmt(r['median_b'])} | {_fmt(d['estimate'])} [{_fmt(d['ci_low'])}, {_fmt(d['ci_high'])}] | {_fmt(r['u'])} | {_fmt(r['p_value'])} | {_fmt(h.get('p_holm'))} | {h.get('reject', '—')} | {_fmt(r['engineering_threshold_value'])} | {_fmt(r['engineering_meaningful'])} |")
            if r.get("fail_value") == "budget":
                lines.append(f"|  | FAIL runs entered at budget: a={r['fail_at_budget_a']} b={r['fail_at_budget_b']} |  |  |  |  |  |  |  |  |  |  |")
            if r["excluded_a"] or r["excluded_b"]:
                lines.append(f"|  | excluded (no value): a={len(r['excluded_a'])} b={len(r['excluded_b'])} |  |  |  |  |  |  |  |  |  |  |")
                for name, items in (r.get("excluded_reasons") or {}).items():
                    for item in items:
                        lines.append(f"|  | excluded from {name}: {item['run_id']} ({item['reason']}) |  |  |  |  |  |  |  |  |  |  |")
    if summary.get("holm_missing"):
        lines += ["", f"🔴 **p-value not computable for {', '.join(summary['holm_missing'])}**: entered the Holm family as p = 1 "
                      f"(not supported); the family size stays {summary.get('holm_family_size')}."]
    decisions = summary.get("confirmatory_decisions") or []
    if decisions:
        lines += ["", "## Confirmatory decisions (combined rule)", "",
                  "SUPPORTED only if all three hold: (i) Holm-adjusted p < 0.05 (strict); (ii) the 95% bootstrap interval of median(a) − median(b) "
                  "excludes 0 on the predicted side; (iii) median(a) − median(b) reaches the engineering threshold on the predicted side. "
                  "A component that cannot be computed counts as not met.", "",
                  "For a two-sided comparison (ii) and (iii) accept either side; the observed direction is reported.", "",
                  "| id | predicted | observed | (i) p Holm < 0.05 | (ii) CI excludes 0 in direction | (iii) threshold met in direction | verdict | notes |",
                  "|---|---|---|---|---|---|---|---|"]
        for d in decisions:
            direction = {"a_lt_b": "a < b", "a_gt_b": "a > b", "two_sided": "two-sided (either)"}.get(d["predicted_direction"], str(d["predicted_direction"]))
            lines.append(f"| {d['id']} | {direction} | {d.get('observed_direction_label') or '—'} | {_yes(d['holm_p_below_alpha'])} (p={_fmt(d['p_holm'])}) | "
                         f"{_yes(d['ci_excludes_zero_in_direction'])} ([{_fmt(d['ci_low'])}, {_fmt(d['ci_high'])}]) | "
                         f"{_yes(d['threshold_met_in_direction'])} (Δ={_fmt(d['effect'])}, threshold {_fmt(d['engineering_threshold_value'])}) | "
                         f"**{d['verdict']}** | {'; '.join(d['flags']) or '—'} |")
    sensitivities = [r for r in summary["results"] if r["kind"] == "comparison" and r.get("sensitivity")]
    if sensitivities:
        lines += ["", "## Sensitivity analyses (not in the Holm family; unadjusted p)", "",
                  "| id | variant | removed a/b | n a/b | median a | median b | Δ median [95% bootstrap] | U | p | engineering threshold | meaningful |",
                  "|---|---|---|---|---|---|---|---|---|---|---|"]
        for r in sensitivities:
            for v in r["sensitivity"]:
                d = v["median_difference"]
                lines.append(f"| {r['id']} | {v['description']} | {v['removed_a']}/{v['removed_b']} | {v['n_a']}/{v['n_b']} | {_fmt(v['median_a'])} | {_fmt(v['median_b'])} | {_fmt(d['estimate'])} [{_fmt(d['ci_low'])}, {_fmt(d['ci_high'])}] | {_fmt(v['u'])} | {_fmt(v['p_value'])} | {_fmt(v['engineering_threshold_value'])} | {_fmt(v['engineering_meaningful'])} |")
    ordered = [r for r in summary["results"] if r["kind"] == "comparison" and r.get("fail_order_min_o")]
    for r in ordered:
        lines += ["", f"## {r['id']}: lowest O by failure order (descriptive, not tested)", "",
                  "Each faulted agent's lowest Operational Reliability, split by which faulted agent failed first (first window timeout).", "",
                  "| group | first to fail: n, median [min, max] | second to fail: n, median [min, max] | never failed in window: n |", "|---|---|---|---|"]
        for name in ("a", "b"):
            g = r["fail_order_min_o"][name]
            selector = r[name]
            lines.append(f"| {_label(selector)} | {g['first_to_fail']['n']}, {_spread(g['first_to_fail']['values'])} | "
                         f"{g['second_to_fail']['n']}, {_spread(g['second_to_fail']['values'])} | {g['not_failed']['n']} |")
    for r in summary["results"]:
        if r["kind"] == "reinclusion":
            title = "descriptive; proportion by Fisher exact" if r.get("fisher") else "descriptive only"
            lines += ["", f"## {r['id']}: re-inclusion time ({title})" + (f" — {r['role']}" if r.get("role") else ""), "", "| group | observations | re-included | censored | median s | min s | max s |", "|---|---|---|---|---|---|---|"]
            for name in ("a", "b"):
                g = r["groups"][name]
                lines.append(f"| {_label(g['selector'])} | {g['observations']} | {g['reincluded']} | {g['censored']} | {_fmt(g['median_reincluded_seconds'])} | {_fmt(g['min_seconds'])} | {_fmt(g['max_seconds'])} |")
            if r.get("fisher"):
                lines.append(f"\nFisher exact (re-included vs censored): p = {_fmt(r['fisher']['p_value'])}")
        if r["kind"] == "exploratory_penalty":
            lines += ["", f"## {r['id']} (exploratory): honest-agent ReliabilityPenalty", "", "| mode | agent-runs | with penalty sample | min margin | median margin | median operational share |", "|---|---|---|---|---|---|"]
            for mode, s in sorted(r["summary"].items()):
                lines.append(f"| {mode} | {s['agent_runs']} | {s['with_penalty_sample']} | {_fmt(s['min_margin'])} | {_fmt(s['median_margin'])} | {_fmt(s['median_operational_share'])} |")
    lines += ["", "## Event-log vs checkpoint transitions (diagnostic)", ""]
    diffs = summary.get("source_discrepancies") or []
    if not diffs:
        lines.append("No agent-run where events.jsonl and checkpoint.json disagree (or no checkpoints present).")
    else:
        lines += ["Disagreement on whether the agent was ever deprioritized (assignment-round reconstruction vs checkpoint transitions) or ever quarantined (agent_state_transition to quarantined or quarantine events vs checkpoint). Candidate states are sampled only at assignment decisions, and stage0 emits agent_state_transition events only after a result is applied. The checkpoint keeps at most 24 transitions per agent (capped = earlier transitions dropped). The pre-registered metrics use the events.", "",
                  "| run | agent | deprioritized rounds (events) | deprioritized transitions (checkpoint) | quarantined (events) | quarantined (checkpoint) | checkpoint capped |", "|---|---|---|---|---|---|---|"]
        lines += [f"| {d['run_id']} | {d['agent']} | {d['deprioritized_rounds']} | {d['checkpoint_deprioritized']} | {d['events_quarantined']} | {d['checkpoint_quarantined']} | {d['checkpoint_capped']} |" for d in diffs]
    lines += _s2_markdown(summary)
    lines.append("")
    return "\n".join(lines)


# --- S2 supplementary study -------------------------------------------------

S2_KINDS = ("proportion_comparison", "s2_condition_summary")


def _frac(d: dict) -> str:
    return f"{d['k']}/{d['n']}" if d else "—"


def _s2_markdown(summary: dict) -> list[str]:
    """S2 sections; empty for the formal and S1 configurations."""
    results = summary["results"]
    lines: list[str] = []
    checks = summary.get("s2_input_checks")
    if checks is not None:
        lines += ["", "## S2 input checks (passed)", "",
                  "No pilot run, every run in the condition table with its labels, valid runs = expected runs per condition, "
                  "budgets and the HET rate equal the lock appendix.", "",
                  "Valid runs by condition: " + (", ".join(f"{k} {v}" for k, v in checks["runs_by_condition"].items()) or "none"),
                  "HET token-bucket rates (bytes/s: runs): " + (", ".join(f"{k}: {v}" for k, v in checks["het_rates"].items()) or "none")]
    for r in results:
        if r["kind"] == "proportion_comparison":
            d = r["difference"]
            lines += ["", f"## {r['id']} ({r.get('family') or 'not in a family'}): proportion comparison", "", r.get("description", ""), "",
                      f"- a {_label(r['a'])}: {r['k_a']}/{r['n_a']} (not evaluable {len(r['not_evaluable_a'])})",
                      f"- b {_label(r['b'])}: {r['k_b']}/{r['n_b']} (not evaluable {len(r['not_evaluable_b'])})",
                      f"- difference p_a - p_b = {_fmt(d['estimate'])}, Newcombe 95% [{_fmt(d['ci_low'])}, {_fmt(d['ci_high'])}]",
                      f"- Fisher exact two-sided p = {_fmt(r['p_value'])}; threshold {_fmt(r.get('engineering_threshold_value'))}; "
                      f"predicted {r['predicted_direction']}; observed {r.get('observed_direction')}"]
        if r["kind"] == "property" and r.get("exposure"):
            e = r["exposure"]
            lines += ["", f"## {r['id']}: fault exposure (S1 check)", "",
                      f"Exposed runs {e['exposed_runs']} (property holds in {e['exposed_successes']}/{e['exposed_trials']}), "
                      f"unexposed {len(e['unexposed_runs'])}, unknown {e['unknown_exposure']}."]
            if e["unexposed_runs"]:
                lines.append("Unexposed (kept in the data): " + ", ".join(e["unexposed_runs"]))
        if r["kind"] == "property" and r["predicate"] == "s2_atk_four_clauses" and r.get("rows"):
            rules = {}
            for row in r["rows"]:
                for agent_rules in (row.get("quarantine_rules") or {}).values():
                    for rule in agent_rules[:1]:
                        rules[rule] = rules.get(rule, 0) + 1
            lines += ["", f"{r['id']}: rule of the first quarantine of the attacking agent (descriptive): "
                      + (", ".join(f"{k} {v}" for k, v in sorted(rules.items())) or "none")]
        if r["kind"] == "s2_condition_summary":
            lines += ["", f"## {r['id']} (descriptive)", "", r.get("description", ""), "",
                      "| condition | scenario | mode | variant | runs | PASS | completion median [IQR] s | FPR confirmatory | FPR CP1 | honest deprioritized | quarantine rules | write_failed | requeue identity (holds/fails/unknown) | retrans. ratio confirmatory median | retrans. ratio total median | detection |",
                      "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
            for c in r["conditions"]:
                if c.get("missing"):
                    lines.append(f"| {c['condition_id']} | {c['scenario']} | {c['mode']} | {c['variant']} | missing (no runs){'; ' + c['note'] if c.get('note') else ''} |"
                                 + " |" * 11)
                    continue
                ct = c["completion_seconds"]
                det = c["detection"]
                rules = ", ".join(f"{k} {v}" for k, v in sorted(c["quarantine_rules"].items())) or "—"
                ident = c["requeue_identity"]
                lines.append(f"| {c['condition_id']} | {c['scenario']} | {c['mode']} | {c['variant']} | {c['runs']} | {c['pass']} | {_fmt(ct['median'])} [{_fmt(ct['q1'])}, {_fmt(ct['q3'])}] | "
                             f"{_frac(c['fpr_confirmatory_quarantined'])} | {_frac(c['fpr_cp1_suspicious_or_quarantined'])} | {_frac(c['honest_deprioritized'])} | {rules} | "
                             f"{c['write_failed_results']} | {ident['holds']}/{len(ident['fails'])}/{ident['unknown']} | "
                             f"{_fmt(c['retransmission_ratio_confirmatory']['median'])} | {_fmt(c['retransmission_ratio_total']['median'])} | "
                             + ("—" if det is None else f"{det['detected']}/{det['denominator']} = {_fmt(det['rate'])} (injections {det['injections']}, missed {det['missed']}, "
                                                     "undetermined " + (", ".join(f"{k} {v}" for k, v in det["undetermined_by_reason"].items()) or "0") + ")") + " |")
            if r.get("write_failed_by_agent"):
                lines += ["", "write_failed results by agent (descriptive; H2b′ discussion, review G7):"]
                for cid, agents in r["write_failed_by_agent"].items():
                    lines.append(f"- {cid}: " + (", ".join(f"{a} {n}" for a, n in agents.items()) or "none"))
    not_executed = [r["id"] for r in results if r.get("not_executed")]
    if not_executed:
        lines += ["", "## Not executed", "", "HET was not executable (no calibrated rate met the lease constraints, section 9): "
                  + ", ".join(not_executed) + " not executed."]
    return lines
