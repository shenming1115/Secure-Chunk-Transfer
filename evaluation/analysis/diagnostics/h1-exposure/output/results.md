# Analysis results

Runs: 30 total, 30 valid (PASS 30, FAIL 0), INCOMPLETE 0 (excluded).

## Data quality: first-task loss (startup race, not a metric)

0/30 valid runs lost an agent's first targeted task (never delivered by JetStream). These runs stay in every analysis with their PASS/FAIL outcome; comparisons with an exclude_first_task_lost sensitivity analysis also report results without them.


## Shared-network detection (diagnostic)

Runs in which at least one assignment decision trace has shared_network_degraded = true; checkpoint disagreements count runs where CorrelatedDegradationDetections > 0 does not match.

| scenario | mode | variant | triggered / runs | first degraded s after first assignment (median) | detection delay s: median [min, max] | checkpoint disagreements |
|---|---|---|---|---|---|---|
| persistent-malicious | dual-trust-adaptive | full | 0/10 | — | — | 0 |
| persistent-malicious | verification-driven-fixed | full | 0/10 | — | — | 0 |
| persistent-malicious | verification-only | full | 0/10 | — | — | 0 |

Detection delay: first decision trace with shared_network_degraded = true minus the first window timeout of the second faulted agent to fail (upper bound; traces are sampled at assignments). The detection is passive: it needs a second failing agent, so the first agent to fail is always penalised in full.

## Failures and retry exhaustion (per version)

FAIL runs stay valid data; the sub-reason comes from the orchestration (run.json failure_reason). Exhausted chunks: checkpoint MaxAttemptFailures (a chunk marked failed after -max-attempts). Late result: an agent delivered a chunk after it was marked failed (result ignored, state=failed). Output: SHA-256 of the received file vs the source, where the orchestration recorded it.

| scenario | mode | variant | FAIL / runs | failure sub-reasons | runs with exhausted chunk (chunks) | runs with late result for failed chunk | output ≠ source / checked |
|---|---|---|---|---|---|---|---|
| persistent-malicious | dual-trust-adaptive | full | 0/10 | — | 0 (0) | 0 | 0/10 |
| persistent-malicious | verification-driven-fixed | full | 0/10 | — | 0 (0) | 0 | 0/10 |
| persistent-malicious | verification-only | full | 0/10 | — | 0 (0) | 0 | 0/10 |

## Property hypotheses (no significance test)

Each mode is judged on its own. Holds = runs satisfying the predicate / evaluable runs; every selected run stays in the data. “No data” = no run of this mode and scenario.

| id | selected runs | holds | 95% CI (Clopper-Pearson) | not evaluable | integrity failures | target met |
|---|---|---|---|---|---|---|
| H1[verification-only] | 10 | 10/10 | [0.692, 1] | 0 | 0 | False |
| H1[verification-driven-fixed] | 10 | 10/10 | [0.692, 1] | 0 | 0 | False |
| H1[dual-trust-adaptive] | 10 | 10/10 | [0.692, 1] | 0 | 0 | False |
| H1-negative-control[performance-only] (negative control, not counted) | 0 | no data | — | — | — | — |
| H2a[verification-only] | 0 | no data | — | — | — | — |
| H2a[verification-driven-fixed] | 0 | no data | — | — | — | — |
| H2a[dual-trust-adaptive] | 0 | no data | — | — | — | — |
| H3a | 0 | no data | — | — | — | — |

## H1-descriptive (descriptive, no test)

| mode | runs | malicious agent quarantined | honest agents quarantined | completion s: median [min, max] | first security failure → quarantined s: median [min, max] | malicious agent assignments: median [min, max] (runs with ≤ 1) |
|---|---|---|---|---|---|---|
| dual-trust-adaptive | 10 | 10/10 | 0 | 0.14 [0.124, 0.176] | 0.0235 [0.00553, 0.0386] | 3 [3, 3] (0) |
| verification-driven-fixed | 10 | 10/10 | 0 | 0.149 [0.122, 0.169] | 0.0153 [0.00604, 0.0263] | 3 [3, 3] (0) |
| verification-only | 10 | 10/10 | 0 | 0.156 [0.137, 0.187] | 0.0248 [0.0128, 0.0384] | 3 [3, 3] (0) |

## X-repeat3-shared (descriptive, no test, exploratory control: not in the Holm family, no confirmatory decision)

| mode | runs | malicious agent quarantined | honest agents quarantined | completion s: median [min, max] | first security failure → quarantined s: median [min, max] | malicious agent assignments: median [min, max] (runs with ≤ 1) |
|---|---|---|---|---|---|---|

## Confirmatory family (Holm, α=0.05): H2b, H3b-deprioritized, H3b-minO

| id | metric | n a/b | median a | median b | Δ median [95% bootstrap] | U | p | p Holm | reject | engineering threshold | meaningful |
|---|---|---|---|---|---|---|---|---|---|---|---|
| H2b | completion_seconds | 0/0 | — | — | — [—, —] | — | — | — | None | — | — |
|  | FAIL runs entered at budget: a=0 b=0 |  |  |  |  |  |  |  |  |  |  |
| H3b-minO | faulted_honest_mean_min_o | 0/0 | — | — | — [—, —] | — | — | — | None | 0.1 | — |
| H3b-deprioritized | faulted_honest_deprioritized_rounds | 0/0 | — | — | — [—, —] | — | — | — | None | 1 | — |

## Sensitivity analyses (not in the Holm family; unadjusted p)

| id | variant | removed a/b | n a/b | median a | median b | Δ median [95% bootstrap] | U | p | engineering threshold | meaningful |
|---|---|---|---|---|---|---|---|---|---|---|
| H2b | FAIL runs excluded | 0/0 | 0/0 | — | — | — [—, —] | — | — | — | — |
| H2b | runs with first-task loss excluded | 0/0 | 0/0 | — | — | — [—, —] | — | — | — | — |
| H3b-minO | runs with first-task loss excluded | 0/0 | 0/0 | — | — | — [—, —] | — | — | 0.1 | — |
| H3b-minO | FAIL runs excluded | 0/0 | 0/0 | — | — | — [—, —] | — | — | 0.1 | — |
| H3b-deprioritized | runs with first-task loss excluded | 0/0 | 0/0 | — | — | — [—, —] | — | — | 1 | — |
| H3b-deprioritized | FAIL runs excluded | 0/0 | 0/0 | — | — | — [—, —] | — | — | 1 | — |

## H3b-minO: lowest O by failure order (descriptive, not tested)

Each faulted agent's lowest Operational Reliability, split by which faulted agent failed first (first window timeout).

| group | first to fail: n, median [min, max] | second to fail: n, median [min, max] | never failed in window: n |
|---|---|---|---|
| variant=full | 0, — | 0, — | 0 |
| variant=no-shared-network-awareness | 0, — | 0, — | 0 |

## H2b-reinclusion: re-inclusion time (descriptive; proportion by Fisher exact) — secondary metric of H2b

| group | observations | re-included | censored | median s | min s | max s |
|---|---|---|---|---|---|---|
| scenario=['temporary-timeout-and-recovery'], mode=dual-trust-adaptive, variant=full | 0 | 0 | 0 | — | — | — |
| scenario=['temporary-timeout-and-recovery'], mode=verification-driven-fixed | 0 | 0 | 0 | — | — | — |

Fisher exact (re-included vs censored): p = —

## X-reinclusion-shared: re-inclusion time (descriptive only) — additional descriptive result

| group | observations | re-included | censored | median s | min s | max s |
|---|---|---|---|---|---|---|
| mode=dual-trust-adaptive, scenario=['shared-network-fault-with-malicious-control'], variant=full | 0 | 0 | 0 | — | — | — |
| mode=dual-trust-adaptive, scenario=['shared-network-fault-with-malicious-control'], variant=no-shared-network-awareness | 0 | 0 | 0 | — | — | — |

## X-penalty (exploratory): honest-agent ReliabilityPenalty

| mode | agent-runs | with penalty sample | min margin | median margin | median operational share |
|---|---|---|---|---|---|
| verification-driven-fixed | 30 | 30 | 6 | 6 | — |
| verification-only | 30 | 30 | 6 | 6 | — |

## Event-log vs checkpoint transitions (diagnostic)

No agent-run where events.jsonl and checkpoint.json disagree (or no checkpoints present).
