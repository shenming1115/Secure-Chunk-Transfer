# Analysis results

Runs: 108 total, 108 valid (PASS 107, FAIL 1), INCOMPLETE 0 (excluded).

## Data quality: first-task loss (startup race, not a metric)

0/108 valid runs lost an agent's first targeted task (never delivered by JetStream). These runs stay in every analysis with their PASS/FAIL outcome; comparisons with an exclude_first_task_lost sensitivity analysis also report results without them.


## Shared-network detection (diagnostic)

Runs in which at least one assignment decision trace has shared_network_degraded = true; checkpoint disagreements count runs where CorrelatedDegradationDetections > 0 does not match.

| scenario | mode | variant | triggered / runs | first degraded s after first assignment (median) | detection delay s: median [min, max] | checkpoint disagreements |
|---|---|---|---|---|---|---|
| normal | dual-trust-adaptive | full | 0/2 | — | — | 0 |
| normal | verification-driven-fixed | full | 0/2 | — | — | 0 |
| persistent-malicious | dual-trust-adaptive | full | 0/2 | — | — | 0 |
| persistent-malicious | verification-driven-fixed | full | 0/2 | — | — | 0 |
| persistent-malicious | verification-only | full | 0/2 | — | — | 0 |
| shared-network-fault-with-malicious-control | dual-trust-adaptive | full | 47/47 | 4.03 | 0.00787 [0.0039, 0.996] | 0 |
| shared-network-fault-with-malicious-control | dual-trust-adaptive | no-shared-network-awareness | 0/47 | — | — | 0 |
| temporary-timeout-and-recovery | dual-trust-adaptive | full | 0/2 | — | — | 0 |
| temporary-timeout-and-recovery | verification-driven-fixed | full | 0/2 | — | — | 0 |

Detection delay: first decision trace with shared_network_degraded = true minus the first window timeout of the second faulted agent to fail (upper bound; traces are sampled at assignments). The detection is passive: it needs a second failing agent, so the first agent to fail is always penalised in full.

## Failures and retry exhaustion (per version)

FAIL runs stay valid data; the sub-reason comes from the orchestration (run.json failure_reason). Exhausted chunks: checkpoint MaxAttemptFailures (a chunk marked failed after -max-attempts). Late result: an agent delivered a chunk after it was marked failed (result ignored, state=failed). Output: SHA-256 of the received file vs the source, where the orchestration recorded it.

| scenario | mode | variant | FAIL / runs | failure sub-reasons | runs with exhausted chunk (chunks) | runs with late result for failed chunk | output ≠ source / checked |
|---|---|---|---|---|---|---|---|
| normal | dual-trust-adaptive | full | 0/2 | — | 0 (0) | 0 | 0/2 |
| normal | verification-driven-fixed | full | 0/2 | — | 0 (0) | 0 | 0/2 |
| persistent-malicious | dual-trust-adaptive | full | 0/2 | — | 0 (0) | 0 | 0/2 |
| persistent-malicious | verification-driven-fixed | full | 0/2 | — | 0 (0) | 0 | 0/2 |
| persistent-malicious | verification-only | full | 0/2 | — | 0 (0) | 0 | 0/2 |
| shared-network-fault-with-malicious-control | dual-trust-adaptive | full | 0/47 | — | 0 (0) | 0 | 0/27 |
| shared-network-fault-with-malicious-control | dual-trust-adaptive | no-shared-network-awareness | 1/47 | coordinator_invariant_late_redelivery: 1/47 | 1 (1) | 1 | 0/27 |
| temporary-timeout-and-recovery | dual-trust-adaptive | full | 0/2 | — | 0 (0) | 0 | 0/2 |
| temporary-timeout-and-recovery | verification-driven-fixed | full | 0/2 | — | 0 (0) | 0 | 0/2 |

## Fault schedule and manipulation check

Design rule: the shared-network-fault-with-malicious-control window is at least 6 s (3 lease periods). 74/94 runs comply; 🔴 **schedule error in: shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r1, shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r10, shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r2, shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r3, shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r4, shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r5, shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r6, shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r7, shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r8, shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r9, shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r1, shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r10, shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r2, shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r3, shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r4, shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r5, shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r6, shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r7, shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r8, shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r9**.

🔴 **Manipulation check (ablation only): every faulted agent saw >= 3 timeouts caused by the window in 37/47 runs (79%).** Below 100%: the ablation did not always receive the intended fault intensity; no run is excluded, see the runs below and explain them in the report.

| ablation run below the reference | window timeouts per faulted agent |
|---|---|
| shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r1 | network-agent-a=2, network-agent-b=2 |
| shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r10 | network-agent-a=2, network-agent-b=2 |
| shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r2 | network-agent-a=2, network-agent-b=2 |
| shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r3 | network-agent-a=2, network-agent-b=2 |
| shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r4 | network-agent-a=2, network-agent-b=2 |
| shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r5 | network-agent-a=2, network-agent-b=2 |
| shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r6 | network-agent-a=2, network-agent-b=2 |
| shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r7 | network-agent-a=2, network-agent-b=2 |
| shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r8 | network-agent-a=2, network-agent-b=2 |
| shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r9 | network-agent-a=2, network-agent-b=2 |

Window timeouts of the other runs with a fault (descriptive only; not used to exclude runs; runs.csv window_timeouts_below_3):

| scenario | mode | variant | runs | first to fail: median [min, max] | second to fail: median [min, max] | runs with an agent below 3 |
|---|---|---|---|---|---|---|
| shared-network-fault-with-malicious-control | dual-trust-adaptive | full | 47 | 4 [2, 4] | 2 [2, 4] | 32 |
| temporary-timeout-and-recovery | dual-trust-adaptive | full | 2 | 2 [2, 2] | — | 2 |
| temporary-timeout-and-recovery | verification-driven-fixed | full | 2 | 2 [2, 2] | — | 2 |

## Property hypotheses (no significance test)

Each mode is judged on its own. Holds = runs satisfying the predicate / evaluable runs; every selected run stays in the data. “No data” = no run of this mode and scenario.

| id | selected runs | holds | 95% CI (Clopper-Pearson) | not evaluable | integrity failures | target met |
|---|---|---|---|---|---|---|
| H1[verification-only] | 2 | 2/2 | [0.158, 1] | 0 | 0 | False |
| H1[verification-driven-fixed] | 2 | 2/2 | [0.158, 1] | 0 | 0 | False |
| H1[dual-trust-adaptive] | 2 | 2/2 | [0.158, 1] | 0 | 0 | False |
| H1-negative-control[performance-only] (negative control, not counted) | 0 | no data | — | — | — | — |
| H2a[verification-only] | 0 | no data | — | — | — | — |
| H2a[verification-driven-fixed] | 2 | 2/2 | [0.158, 1] | 0 | 0 | False |
| H2a[dual-trust-adaptive] | 2 | 2/2 | [0.158, 1] | 0 | 0 | False |
| H3a | 47 | 0/47 | [0, 0.0755] | 0 | 0 | False |

* H3a prerequisite: shared_network_degraded seen in 47/47 runs

## H1-descriptive (descriptive, no test)

| mode | runs | completion s: median [min, max] | first security failure → quarantined s: median [min, max] | malicious agents never quarantined |
|---|---|---|---|---|
| dual-trust-adaptive | 2 | 0.151 [0.135, 0.167] | 0.00883 [0.00709, 0.0106] | 0 |
| verification-driven-fixed | 2 | 0.156 [0.155, 0.157] | 0.00971 [0.0085, 0.0109] | 0 |
| verification-only | 2 | 0.147 [0.146, 0.148] | 0.0111 [0.00788, 0.0142] | 0 |

## Confirmatory family (Holm, α=0.05): H2b, H3b-deprioritized, H3b-minO

| id | metric | n a/b | median a | median b | Δ median [95% bootstrap] | U | p | p Holm | reject | engineering threshold | meaningful |
|---|---|---|---|---|---|---|---|---|---|---|---|
| H2b | completion_seconds | 2/2 | 17.4 | 16.9 | 0.501 [-0.33, 1.33] | 2 | 1 | 1 | False | 1.69 | False |
|  | FAIL runs entered at budget: a=0 b=0 |  |  |  |  |  |  |  |  |  |  |
| H3b-minO | faulted_honest_mean_min_o | 47/47 | 0.8 | 1.67e-16 | 0.8 [0.767, 0.8] | 2.21e+03 | 3.78e-18 | 1.13e-17 | True | 0.1 | True |
| H3b-deprioritized | faulted_honest_deprioritized_rounds | 47/47 | 0 | 106 | -106 [-113, -96] | 235 | 8.97e-14 | 1.79e-13 | True | 1 | True |

## Sensitivity analyses (not in the Holm family; unadjusted p)

| id | variant | removed a/b | n a/b | median a | median b | Δ median [95% bootstrap] | U | p | engineering threshold | meaningful |
|---|---|---|---|---|---|---|---|---|---|---|
| H2b | FAIL runs excluded | 0/0 | 2/2 | 17.4 | 16.9 | 0.501 [-0.33, 1.33] | 2 | 1 | 1.69 | False |
| H2b | runs with first-task loss excluded | 0/0 | 2/2 | 17.4 | 16.9 | 0.501 [-0.33, 1.33] | 2 | 1 | 1.69 | False |
| H3b-minO | runs with first-task loss excluded | 0/0 | 47/47 | 0.8 | 1.67e-16 | 0.8 [0.767, 0.8] | 2.21e+03 | 3.78e-18 | 0.1 | True |
| H3b-minO | FAIL runs excluded | 0/1 | 47/46 | 0.8 | 1.67e-16 | 0.8 [0.767, 0.8] | 2.16e+03 | 6.27e-18 | 0.1 | True |
| H3b-deprioritized | runs with first-task loss excluded | 0/0 | 47/47 | 0 | 106 | -106 [-113, -96] | 235 | 8.97e-14 | 1 | True |
| H3b-deprioritized | FAIL runs excluded | 0/1 | 47/46 | 0 | 106 | -106 [-113, -96] | 235 | 1.3e-13 | 1 | True |

## H3b-minO: lowest O by failure order (descriptive, not tested)

Each faulted agent's lowest Operational Reliability, split by which faulted agent failed first (first window timeout).

| group | first to fail: n, median [min, max] | second to fail: n, median [min, max] | never failed in window: n |
|---|---|---|---|
| variant=full | 47, 0.667 [0.6, 0.933] | 47, 0.933 [0.733, 0.933] | 0 |
| variant=no-shared-network-awareness | 47, 1.67e-16 [1.67e-16, 0.667] | 47, 1.67e-16 [1.67e-16, 0.667] | 0 |

## H2b-reinclusion: re-inclusion time (descriptive; proportion by Fisher exact) — secondary metric of H2b

| group | observations | re-included | censored | median s | min s | max s |
|---|---|---|---|---|---|---|
| scenario=['temporary-timeout-and-recovery'], mode=dual-trust-adaptive, variant=full | 2 | 2 | 0 | 0.902 | 0.779 | 1.03 |
| scenario=['temporary-timeout-and-recovery'], mode=verification-driven-fixed | 2 | 2 | 0 | 0.932 | 0.779 | 1.09 |

Fisher exact (re-included vs censored): p = 1

## X-reinclusion-shared: re-inclusion time (descriptive only) — additional descriptive result

| group | observations | re-included | censored | median s | min s | max s |
|---|---|---|---|---|---|---|
| mode=dual-trust-adaptive, scenario=['shared-network-fault-with-malicious-control'], variant=full | 94 | 94 | 0 | 1.19 | 0.329 | 3.86 |
| mode=dual-trust-adaptive, scenario=['shared-network-fault-with-malicious-control'], variant=no-shared-network-awareness | 94 | 94 | 0 | 0.686 | 0.335 | 1.56 |

## X-penalty (exploratory): honest-agent ReliabilityPenalty

| mode | agent-runs | with penalty sample | min margin | median margin | median operational share |
|---|---|---|---|---|---|
| verification-driven-fixed | 14 | 14 | 0 | 6 | 1 |
| verification-only | 2 | 2 | 6 | 6 | — |

## Event-log vs checkpoint transitions (diagnostic)

No agent-run where events.jsonl and checkpoint.json disagree (or no checkpoints present).
