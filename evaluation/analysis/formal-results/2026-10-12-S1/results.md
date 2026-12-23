# Analysis results

Runs: 60 total, 60 valid (PASS 60, FAIL 0), INCOMPLETE 0 (excluded).

## Data quality: first-task loss (startup race, not a metric)

0/60 valid runs lost an agent's first targeted task (never delivered by JetStream). These runs stay in every analysis with their PASS/FAIL outcome; comparisons with an exclude_first_task_lost sensitivity analysis also report results without them.


## Shared-network detection (diagnostic)

Runs in which at least one assignment decision trace has shared_network_degraded = true; checkpoint disagreements count runs where CorrelatedDegradationDetections > 0 does not match.

| scenario | mode | variant | triggered / runs | first degraded s after first assignment (median) | detection delay s: median [min, max] | checkpoint disagreements |
|---|---|---|---|---|---|---|
| temporary-timeout-and-recovery | dual-trust-adaptive | full | 0/20 | — | — | 0 |
| temporary-timeout-and-recovery | verification-driven-fixed | full | 0/20 | — | — | 0 |
| temporary-timeout-and-recovery | verification-only | full | 1/20 | 4.94 | — | 0 |

Detection delay: first decision trace with shared_network_degraded = true minus the first window timeout of the second faulted agent to fail (upper bound; traces are sampled at assignments). The detection is passive: it needs a second failing agent, so the first agent to fail is always penalised in full.

## Failures and retry exhaustion (per version)

FAIL runs stay valid data; the sub-reason comes from the orchestration (run.json failure_reason). Exhausted chunks: checkpoint MaxAttemptFailures (a chunk marked failed after -max-attempts). Late result: an agent delivered a chunk after it was marked failed (result ignored, state=failed). Output: SHA-256 of the received file vs the source, where the orchestration recorded it.

| scenario | mode | variant | FAIL / runs | failure sub-reasons | runs with exhausted chunk (chunks) | runs with late result for failed chunk | output ≠ source / checked |
|---|---|---|---|---|---|---|---|
| temporary-timeout-and-recovery | dual-trust-adaptive | full | 0/20 | — | 0 (0) | 0 | 0/20 |
| temporary-timeout-and-recovery | verification-driven-fixed | full | 0/20 | — | 0 (0) | 0 | 0/20 |
| temporary-timeout-and-recovery | verification-only | full | 0/20 | — | 0 (0) | 0 | 0/20 |

## Fault schedule and manipulation check

Window timeouts of the other runs with a fault (descriptive only; not used to exclude runs; runs.csv window_timeouts_below_3):

| scenario | mode | variant | runs | first to fail: median [min, max] | second to fail: median [min, max] | runs with an agent below 3 |
|---|---|---|---|---|---|---|
| temporary-timeout-and-recovery | dual-trust-adaptive | full | 20 | 2 [2, 2] | — | 20 |
| temporary-timeout-and-recovery | verification-driven-fixed | full | 20 | 2 [2, 2] | — | 20 |
| temporary-timeout-and-recovery | verification-only | full | 20 | 2 [2, 2] | — | 20 |

## Property hypotheses (no significance test)

Each mode is judged on its own. Holds = runs satisfying the predicate / evaluable runs; every selected run stays in the data. “No data” = no run of this mode and scenario.

| id | selected runs | holds | 95% CI (Clopper-Pearson) | not evaluable | integrity failures | target met |
|---|---|---|---|---|---|---|
| S1-H2a[verification-only] | 20 | 20/20 | [0.832, 1] | 0 | 0 | True |
| S1-H2a[verification-driven-fixed] | 20 | 20/20 | [0.832, 1] | 0 | 0 | True |
| S1-H2a[dual-trust-adaptive] | 20 | 20/20 | [0.832, 1] | 0 | 0 | True |

## Confirmatory family (Holm, α=0.05): S1-H2b

Mann-Whitney U two-sided, Monte Carlo permutation p-value (valid with ties). The family size is fixed; a comparison without a p-value enters Holm as p = 1. Reject: Holm-adjusted p < 0.05 (strict). Meaningful: |Δ median| ≥ threshold, regardless of direction (see the confirmatory decisions below for the directional rule).

| id | metric | n a/b | median a | median b | Δ median [95% bootstrap] | U | p | p Holm | reject | engineering threshold | meaningful |
|---|---|---|---|---|---|---|---|---|---|---|---|
| S1-H2b | completion_seconds | 20/20 | 14.9 | 14.9 | 0.0248 [-0.145, 0.128] | 204 | 0.926 | 0.926 | False | 1.49 | False |
|  | FAIL runs entered at budget: a=0 b=0 |  |  |  |  |  |  |  |  |  |  |

## Confirmatory decisions (combined rule)

SUPPORTED only if all three hold: (i) Holm-adjusted p < 0.05 (strict); (ii) the 95% bootstrap interval of median(a) − median(b) excludes 0 on the predicted side; (iii) median(a) − median(b) reaches the engineering threshold on the predicted side. A component that cannot be computed counts as not met.

For a two-sided comparison (ii) and (iii) accept either side; the observed direction is reported.

| id | predicted | observed | (i) p Holm < 0.05 | (ii) CI excludes 0 in direction | (iii) threshold met in direction | verdict | notes |
|---|---|---|---|---|---|---|---|
| S1-H2b | two-sided (either) | b_faster | no (p=0.926) | no ([-0.145, 0.128]) | no (Δ=0.0248, threshold 1.49) | **NOT_SUPPORTED** | — |

## Sensitivity analyses (not in the Holm family; unadjusted p)

| id | variant | removed a/b | n a/b | median a | median b | Δ median [95% bootstrap] | U | p | engineering threshold | meaningful |
|---|---|---|---|---|---|---|---|---|---|---|
| S1-H2b | FAIL runs excluded | 0/0 | 20/20 | 14.9 | 14.9 | 0.0248 [-0.145, 0.128] | 204 | 0.926 | 1.49 | False |
| S1-H2b | runs with first-task loss excluded | 0/0 | 20/20 | 14.9 | 14.9 | 0.0248 [-0.145, 0.128] | 204 | 0.926 | 1.49 | False |

## S1-H2b-reinclusion: re-inclusion time (descriptive; proportion by Fisher exact) — secondary metric of H2b

| group | observations | re-included | censored | median s | min s | max s |
|---|---|---|---|---|---|---|
| scenario=['temporary-timeout-and-recovery'], mode=dual-trust-adaptive, variant=full | 20 | 20 | 0 | 0.959 | 0.553 | 1.26 |
| scenario=['temporary-timeout-and-recovery'], mode=verification-driven-fixed | 20 | 20 | 0 | 0.95 | 0.456 | 1.21 |

Fisher exact (re-included vs censored): p = 1

## S1-X-penalty (exploratory): honest-agent ReliabilityPenalty

| mode | agent-runs | with penalty sample | min margin | median margin | median operational share |
|---|---|---|---|---|---|
| verification-driven-fixed | 80 | 80 | 0 | 6 | 1 |
| verification-only | 80 | 80 | -2 | 6 | 1 |

## Event-log vs checkpoint transitions (diagnostic)

No agent-run where events.jsonl and checkpoint.json disagree (or no checkpoints present).
