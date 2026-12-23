# Analysis results

Runs: 40 total, 40 valid (PASS 39, FAIL 1), INCOMPLETE 0 (excluded).

## Data quality: first-task loss (startup race, not a metric)

0/40 valid runs lost an agent's first targeted task (never delivered by JetStream). These runs stay in every analysis with their PASS/FAIL outcome; comparisons with an exclude_first_task_lost sensitivity analysis also report results without them.


## Shared-network detection (diagnostic)

Runs in which at least one assignment decision trace has shared_network_degraded = true; checkpoint disagreements count runs where CorrelatedDegradationDetections > 0 does not match.

| scenario | mode | variant | triggered / runs | first degraded s after first assignment (median) | detection delay s: median [min, max] | checkpoint disagreements |
|---|---|---|---|---|---|---|
| shared-network-fault-with-malicious-control | dual-trust-adaptive | full | 20/20 | 4.04 | 0.00786 [0.0052, 0.147] | 0 |
| shared-network-fault-with-malicious-control | dual-trust-adaptive | no-shared-network-awareness | 0/20 | — | — | 0 |

Detection delay: first decision trace with shared_network_degraded = true minus the first window timeout of the second faulted agent to fail (upper bound; traces are sampled at assignments). The detection is passive: it needs a second failing agent, so the first agent to fail is always penalised in full.

## Failures and retry exhaustion (per version)

FAIL runs stay valid data; the sub-reason comes from the orchestration (run.json failure_reason). Exhausted chunks: checkpoint MaxAttemptFailures (a chunk marked failed after -max-attempts). Late result: an agent delivered a chunk after it was marked failed (result ignored, state=failed). Output: SHA-256 of the received file vs the source, where the orchestration recorded it.

| scenario | mode | variant | FAIL / runs | failure sub-reasons | runs with exhausted chunk (chunks) | runs with late result for failed chunk | output ≠ source / checked |
|---|---|---|---|---|---|---|---|
| shared-network-fault-with-malicious-control | dual-trust-adaptive | full | 0/20 | — | 0 (0) | 0 | 0/20 |
| shared-network-fault-with-malicious-control | dual-trust-adaptive | no-shared-network-awareness | 1/20 | coordinator_invariant_late_redelivery: 1/20 | 1 (1) | 1 | 0/20 |

## Fault schedule and manipulation check

Design rule: the shared-network-fault-with-malicious-control window is at least 6 s (3 lease periods). 40/40 runs comply.

Manipulation check (ablation only): every faulted agent saw >= 3 timeouts caused by the window in 20/20 runs (100%).

Window timeouts of the other runs with a fault (descriptive only; not used to exclude runs; runs.csv window_timeouts_below_3):

| scenario | mode | variant | runs | first to fail: median [min, max] | second to fail: median [min, max] | runs with an agent below 3 |
|---|---|---|---|---|---|---|
| shared-network-fault-with-malicious-control | dual-trust-adaptive | full | 20 | 4 [2, 4] | 2 [2, 4] | 11 |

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
| H3a | 20 | 0/20 | [0, 0.168] | 0 | 0 | False |

* H3a prerequisite: shared_network_degraded seen in 20/20 runs

## H1-descriptive (descriptive, no test)

| mode | runs | completion s: median [min, max] | first security failure → quarantined s: median [min, max] | malicious agents never quarantined |
|---|---|---|---|---|

## Confirmatory family (Holm, α=0.05): H2b, H3b-deprioritized, H3b-minO

| id | metric | n a/b | median a | median b | Δ median [95% bootstrap] | U | p | p Holm | reject | engineering threshold | meaningful |
|---|---|---|---|---|---|---|---|---|---|---|---|
| H2b | completion_seconds | 0/0 | — | — | — [—, —] | — | — | — | None | — | — |
|  | FAIL runs entered at budget: a=0 b=0 |  |  |  |  |  |  |  |  |  |  |
| H3b-minO | faulted_honest_mean_min_o | 20/20 | 0.8 | 1.67e-16 | 0.8 [0.767, 0.8] | 400 | 7.3e-09 | 1.46e-08 | True | 0.1 | True |
| H3b-deprioritized | faulted_honest_deprioritized_rounds | 20/20 | 0 | 114 | -114 [-120, -104] | 0 | 7.95e-09 | 1.46e-08 | True | 1 | True |

## Sensitivity analyses (not in the Holm family; unadjusted p)

| id | variant | removed a/b | n a/b | median a | median b | Δ median [95% bootstrap] | U | p | engineering threshold | meaningful |
|---|---|---|---|---|---|---|---|---|---|---|
| H2b | FAIL runs excluded | 0/0 | 0/0 | — | — | — [—, —] | — | — | — | — |
| H2b | runs with first-task loss excluded | 0/0 | 0/0 | — | — | — [—, —] | — | — | — | — |
| H3b-minO | runs with first-task loss excluded | 0/0 | 20/20 | 0.8 | 1.67e-16 | 0.8 [0.767, 0.8] | 400 | 7.3e-09 | 0.1 | True |
| H3b-minO | FAIL runs excluded | 0/1 | 20/19 | 0.8 | 1.67e-16 | 0.8 [0.767, 0.8] | 380 | 1.32e-08 | 0.1 | True |
| H3b-deprioritized | runs with first-task loss excluded | 0/0 | 20/20 | 0 | 114 | -114 [-120, -104] | 0 | 7.95e-09 | 1 | True |
| H3b-deprioritized | FAIL runs excluded | 0/1 | 20/19 | 0 | 113 | -113 [-117, -104] | 0 | 1.04e-08 | 1 | True |

## H3b-minO: lowest O by failure order (descriptive, not tested)

Each faulted agent's lowest Operational Reliability, split by which faulted agent failed first (first window timeout).

| group | first to fail: n, median [min, max] | second to fail: n, median [min, max] | never failed in window: n |
|---|---|---|---|
| variant=full | 20, 0.733 [0.6, 0.933] | 20, 0.933 [0.867, 0.933] | 0 |
| variant=no-shared-network-awareness | 20, 1.67e-16 [1.67e-16, 1.67e-16] | 20, 1.67e-16 [1.67e-16, 0.333] | 0 |

## H2b-reinclusion: re-inclusion time (descriptive; proportion by Fisher exact) — secondary metric of H2b

| group | observations | re-included | censored | median s | min s | max s |
|---|---|---|---|---|---|---|
| scenario=['temporary-timeout-and-recovery'], mode=dual-trust-adaptive, variant=full | 0 | 0 | 0 | — | — | — |
| scenario=['temporary-timeout-and-recovery'], mode=verification-driven-fixed | 0 | 0 | 0 | — | — | — |

Fisher exact (re-included vs censored): p = —

## X-reinclusion-shared: re-inclusion time (descriptive only) — additional descriptive result

| group | observations | re-included | censored | median s | min s | max s |
|---|---|---|---|---|---|---|
| mode=dual-trust-adaptive, scenario=['shared-network-fault-with-malicious-control'], variant=full | 40 | 40 | 0 | 1.19 | 0.329 | 2.69 |
| mode=dual-trust-adaptive, scenario=['shared-network-fault-with-malicious-control'], variant=no-shared-network-awareness | 40 | 40 | 0 | 0.61 | 0.354 | 1.56 |

## X-penalty (exploratory): honest-agent ReliabilityPenalty

| mode | agent-runs | with penalty sample | min margin | median margin | median operational share |
|---|---|---|---|---|---|

## Event-log vs checkpoint transitions (diagnostic)

No agent-run where events.jsonl and checkpoint.json disagree (or no checkpoints present).
