# Analysis results

Runs: 10 total, 10 valid (PASS 10, FAIL 0), INCOMPLETE 0 (excluded).

## Data quality: first-task loss (startup race, not a metric)

0/10 valid runs lost an agent's first targeted task (never delivered by JetStream). These runs stay in every analysis with their PASS/FAIL outcome; comparisons with an exclude_first_task_lost sensitivity analysis also report results without them.


## Shared-network detection (diagnostic)

Runs in which at least one assignment decision trace has shared_network_degraded = true; checkpoint disagreements count runs where CorrelatedDegradationDetections > 0 does not match.

| scenario | mode | variant | triggered / runs | first degraded s after first assignment (median) | detection delay s: median [min, max] | checkpoint disagreements |
|---|---|---|---|---|---|---|
| shared-network-fault-with-malicious-control | dual-trust-adaptive | full | 5/5 | 2.7 | 0.00695 [0.00641, 0.00887] | 0 |
| shared-network-fault-with-malicious-control | dual-trust-adaptive | no-shared-network-awareness | 0/5 | — | — | 0 |

Detection delay: first decision trace with shared_network_degraded = true minus the first window timeout of the second faulted agent to fail (upper bound; traces are sampled at assignments). The detection is passive: it needs a second failing agent, so the first agent to fail is always penalised in full.

## Failures and retry exhaustion (per version)

FAIL runs stay valid data; the sub-reason comes from the orchestration (run.json failure_reason). Exhausted chunks: checkpoint MaxAttemptFailures (a chunk marked failed after -max-attempts). Late result: an agent delivered a chunk after it was marked failed (result ignored, state=failed). Output: SHA-256 of the received file vs the source, where the orchestration recorded it.

| scenario | mode | variant | FAIL / runs | failure sub-reasons | runs with exhausted chunk (chunks) | runs with late result for failed chunk | output ≠ source / checked |
|---|---|---|---|---|---|---|---|
| shared-network-fault-with-malicious-control | dual-trust-adaptive | full | 0/5 | — | 0 (0) | 0 | 0/5 |
| shared-network-fault-with-malicious-control | dual-trust-adaptive | no-shared-network-awareness | 0/5 | — | 0 (0) | 0 | 0/5 |

## Fault schedule and manipulation check

Design rule: the shared-network-fault-with-malicious-control window is at least 6 s (3 lease periods). 10/10 runs comply.

Manipulation check (ablation only): every faulted agent saw >= 3 timeouts caused by the window in 5/5 runs (100%).

Window timeouts of the other runs with a fault (descriptive only; not used to exclude runs; runs.csv window_timeouts_below_3):

| scenario | mode | variant | runs | first to fail: median [min, max] | second to fail: median [min, max] | runs with an agent below 3 |
|---|---|---|---|---|---|---|
| shared-network-fault-with-malicious-control | dual-trust-adaptive | full | 5 | 4 [3, 4] | 2 [2, 4] | 4 |

## Property hypotheses (no significance test)

Each mode is judged on its own. Holds = runs satisfying the predicate / evaluable runs; every selected run stays in the data. “No data” = no run of this mode and scenario.

| id | selected runs | holds | 95% CI (Clopper-Pearson) | not evaluable | integrity failures | target met |
|---|---|---|---|---|---|---|
| H1[verification-only] | 0 | no data | — | — | — | — |
| H1[verification-driven-fixed] | 0 | no data | — | — | — | — |
| H1[dual-trust-adaptive] | 0 | no data | — | — | — | — |
| H1-negative-control[performance-only] (negative control, not counted) | 0 | no data | — | — | — | — |
| H2a[verification-only] | 0 | no data | — | — | — | — |
| H2a[verification-driven-fixed] | 0 | no data | — | — | — | — |
| H2a[dual-trust-adaptive] | 0 | no data | — | — | — | — |
| H3a | 5 | 0/5 | [0, 0.522] | 0 | 0 | False |

* H3a prerequisite: shared_network_degraded seen in 5/5 runs

## H1-descriptive (descriptive, no test)

| mode | runs | completion s: median [min, max] | first security failure → quarantined s: median [min, max] | malicious agents never quarantined |
|---|---|---|---|---|

## Confirmatory family (Holm, α=0.05): H2b, H3b-deprioritized, H3b-minO

| id | metric | n a/b | median a | median b | Δ median [95% bootstrap] | U | p | p Holm | reject | engineering threshold | meaningful |
|---|---|---|---|---|---|---|---|---|---|---|---|
| H2b | completion_seconds | 0/0 | — | — | — [—, —] | — | — | — | None | — | — |
|  | FAIL runs entered at budget: a=0 b=0 |  |  |  |  |  |  |  |  |  |  |
| H3b-minO | faulted_honest_mean_min_o | 5/5 | 0.783 | 1.67e-16 | 0.783 [0.767, 0.85] | 25 | 0.00729 | 0.0146 | True | 0.1 | True |
| H3b-deprioritized | faulted_honest_deprioritized_rounds | 5/5 | 0 | 105 | -105 [-110, -90] | 0 | 0.00729 | 0.0146 | True | 1 | True |

## Sensitivity analyses (not in the Holm family; unadjusted p)

| id | variant | removed a/b | n a/b | median a | median b | Δ median [95% bootstrap] | U | p | engineering threshold | meaningful |
|---|---|---|---|---|---|---|---|---|---|---|
| H2b | FAIL runs excluded | 0/0 | 0/0 | — | — | — [—, —] | — | — | — | — |
| H2b | runs with first-task loss excluded | 0/0 | 0/0 | — | — | — [—, —] | — | — | — | — |
| H3b-minO | runs with first-task loss excluded | 0/0 | 5/5 | 0.783 | 1.67e-16 | 0.783 [0.767, 0.85] | 25 | 0.00729 | 0.1 | True |
| H3b-minO | FAIL runs excluded | 0/0 | 5/5 | 0.783 | 1.67e-16 | 0.783 [0.767, 0.85] | 25 | 0.00729 | 0.1 | True |
| H3b-deprioritized | runs with first-task loss excluded | 0/0 | 5/5 | 0 | 105 | -105 [-110, -90] | 0 | 0.00729 | 1 | True |
| H3b-deprioritized | FAIL runs excluded | 0/0 | 5/5 | 0 | 105 | -105 [-110, -90] | 0 | 0.00729 | 1 | True |

## H3b-minO: lowest O by failure order (descriptive, not tested)

Each faulted agent's lowest Operational Reliability, split by which faulted agent failed first (first window timeout).

| group | first to fail: n, median [min, max] | second to fail: n, median [min, max] | never failed in window: n |
|---|---|---|---|
| variant=full | 5, 0.633 [0.6, 0.767] | 5, 0.933 [0.867, 0.933] | 0 |
| variant=no-shared-network-awareness | 5, 1.67e-16 [1.67e-16, 1.67e-16] | 5, 1.67e-16 [1.67e-16, 1.67e-16] | 0 |

## H2b-reinclusion: re-inclusion time (descriptive; proportion by Fisher exact) — secondary metric of H2b

| group | observations | re-included | censored | median s | min s | max s |
|---|---|---|---|---|---|---|
| scenario=['temporary-timeout-and-recovery'], mode=dual-trust-adaptive, variant=full | 0 | 0 | 0 | — | — | — |
| scenario=['temporary-timeout-and-recovery'], mode=verification-driven-fixed | 0 | 0 | 0 | — | — | — |

Fisher exact (re-included vs censored): p = —

## X-reinclusion-shared: re-inclusion time (descriptive only) — additional descriptive result

| group | observations | re-included | censored | median s | min s | max s |
|---|---|---|---|---|---|---|
| mode=dual-trust-adaptive, scenario=['shared-network-fault-with-malicious-control'], variant=full | 10 | 10 | 0 | 0.839 | 0.385 | 3.86 |
| mode=dual-trust-adaptive, scenario=['shared-network-fault-with-malicious-control'], variant=no-shared-network-awareness | 10 | 10 | 0 | 0.638 | 0.388 | 0.858 |

## X-penalty (exploratory): honest-agent ReliabilityPenalty

| mode | agent-runs | with penalty sample | min margin | median margin | median operational share |
|---|---|---|---|---|---|

## Event-log vs checkpoint transitions (diagnostic)

No agent-run where events.jsonl and checkpoint.json disagree (or no checkpoints present).
