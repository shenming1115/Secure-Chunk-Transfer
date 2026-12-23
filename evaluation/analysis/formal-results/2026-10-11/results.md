# Analysis results

Runs: 200 total, 200 valid (PASS 193, FAIL 7), INCOMPLETE 0 (excluded).

## Data quality: first-task loss (startup race, not a metric)

0/200 valid runs lost an agent's first targeted task (never delivered by JetStream). These runs stay in every analysis with their PASS/FAIL outcome; comparisons with an exclude_first_task_lost sensitivity analysis also report results without them.


## Shared-network detection (diagnostic)

Runs in which at least one assignment decision trace has shared_network_degraded = true; checkpoint disagreements count runs where CorrelatedDegradationDetections > 0 does not match.

| scenario | mode | variant | triggered / runs | first degraded s after first assignment (median) | detection delay s: median [min, max] | checkpoint disagreements |
|---|---|---|---|---|---|---|
| persistent-malicious | dual-trust-adaptive | full | 0/20 | — | — | 0 |
| persistent-malicious | performance-only | full | 0/20 | — | — | 0 |
| persistent-malicious | verification-driven-fixed | full | 0/20 | — | — | 0 |
| persistent-malicious | verification-only | full | 0/20 | — | — | 0 |
| shared-network-fault-with-malicious-control | dual-trust-adaptive | full | 20/20 | 2.57 | 0.0208 [0.00777, 0.0902] | 0 |
| shared-network-fault-with-malicious-control | dual-trust-adaptive | no-shared-network-awareness | 0/20 | — | — | 0 |
| shared-network-fault-with-malicious-control | dual-trust-adaptive-repeat3 | full | 20/20 | 2.57 | 0.018 [0.00755, 0.0805] | 0 |
| temporary-timeout-and-recovery | dual-trust-adaptive | full | 0/20 | — | — | 0 |
| temporary-timeout-and-recovery | verification-driven-fixed | full | 0/20 | — | — | 0 |
| temporary-timeout-and-recovery | verification-only | full | 0/20 | — | — | 0 |

Detection delay: first decision trace with shared_network_degraded = true minus the first window timeout of the second faulted agent to fail (upper bound; traces are sampled at assignments). The detection is passive: it needs a second failing agent, so the first agent to fail is always penalised in full.

## Failures and retry exhaustion (per version)

FAIL runs stay valid data; the sub-reason comes from the orchestration (run.json failure_reason). Exhausted chunks: checkpoint MaxAttemptFailures (a chunk marked failed after -max-attempts). Late result: an agent delivered a chunk after it was marked failed (result ignored, state=failed). Output: SHA-256 of the received file vs the source, where the orchestration recorded it.

| scenario | mode | variant | FAIL / runs | failure sub-reasons | runs with exhausted chunk (chunks) | runs with late result for failed chunk | output ≠ source / checked |
|---|---|---|---|---|---|---|---|
| persistent-malicious | dual-trust-adaptive | full | 0/20 | — | 0 (0) | 0 | 0/20 |
| persistent-malicious | performance-only | full | 7/20 | coordinator_exit_1: 7/20 | 7 (7) | 0 | 0/13 |
| persistent-malicious | verification-driven-fixed | full | 0/20 | — | 0 (0) | 0 | 0/20 |
| persistent-malicious | verification-only | full | 0/20 | — | 0 (0) | 0 | 0/20 |
| shared-network-fault-with-malicious-control | dual-trust-adaptive | full | 0/20 | — | 0 (0) | 0 | 0/20 |
| shared-network-fault-with-malicious-control | dual-trust-adaptive | no-shared-network-awareness | 0/20 | — | 0 (0) | 0 | 0/20 |
| shared-network-fault-with-malicious-control | dual-trust-adaptive-repeat3 | full | 0/20 | — | 0 (0) | 0 | 0/20 |
| temporary-timeout-and-recovery | dual-trust-adaptive | full | 0/20 | — | 0 (0) | 0 | 0/20 |
| temporary-timeout-and-recovery | verification-driven-fixed | full | 0/20 | — | 0 (0) | 0 | 0/20 |
| temporary-timeout-and-recovery | verification-only | full | 0/20 | — | 0 (0) | 0 | 0/20 |

## Fault schedule and manipulation check

Design rule: the shared-network-fault-with-malicious-control window is at least 6 s (3 lease periods). 60/60 runs comply.

🔴 **Manipulation check (ablation only): every faulted agent saw >= 3 timeouts caused by the window in 12/20 runs (60%).** Below 100%: the ablation did not always receive the intended fault intensity; no run is excluded, see the runs below and explain them in the report.

| ablation run below the reference | window timeouts per faulted agent |
|---|---|
| shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r1 | network-agent-a=2, network-agent-b=4 |
| shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r10 | network-agent-a=2, network-agent-b=4 |
| shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r14 | network-agent-a=2, network-agent-b=4 |
| shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r17 | network-agent-a=2, network-agent-b=4 |
| shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r2 | network-agent-a=2, network-agent-b=4 |
| shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r4 | network-agent-a=2, network-agent-b=4 |
| shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r7 | network-agent-a=2, network-agent-b=4 |
| shared-network-fault-with-malicious-control-dual-trust-adaptive-no-shared-network-awareness-r8 | network-agent-a=2, network-agent-b=4 |

Window timeouts of the other runs with a fault (descriptive only; not used to exclude runs; runs.csv window_timeouts_below_3):

| scenario | mode | variant | runs | first to fail: median [min, max] | second to fail: median [min, max] | runs with an agent below 3 |
|---|---|---|---|---|---|---|
| shared-network-fault-with-malicious-control | dual-trust-adaptive | full | 20 | 4 [4, 4] | 2 [2, 2] | 20 |
| shared-network-fault-with-malicious-control | dual-trust-adaptive-repeat3 | full | 20 | 4 [4, 4] | 2 [2, 2] | 20 |
| temporary-timeout-and-recovery | dual-trust-adaptive | full | 20 | — | — | 20 |
| temporary-timeout-and-recovery | verification-driven-fixed | full | 20 | — | — | 20 |
| temporary-timeout-and-recovery | verification-only | full | 20 | — | — | 20 |

## Property hypotheses (no significance test)

Each mode is judged on its own. Holds = runs satisfying the predicate / evaluable runs; every selected run stays in the data. “No data” = no run of this mode and scenario.

| id | selected runs | holds | 95% CI (Clopper-Pearson) | not evaluable | integrity failures | target met |
|---|---|---|---|---|---|---|
| H1[verification-only] | 20 | 20/20 | [0.832, 1] | 0 | 0 | True |
| H1[verification-driven-fixed] | 20 | 20/20 | [0.832, 1] | 0 | 0 | True |
| H1[dual-trust-adaptive] | 20 | 20/20 | [0.832, 1] | 0 | 0 | True |
| H1-negative-control[performance-only] (negative control, not counted) | 20 | 0/13 | [0, 0.247] | output integrity not recorded (run.json received_matches_source): 7 | 0 | False |
| H2a[verification-only] | 20 | 20/20 | [0.832, 1] | 0 | 0 | True |
| H2a[verification-driven-fixed] | 20 | 20/20 | [0.832, 1] | 0 | 0 | True |
| H2a[dual-trust-adaptive] | 20 | 20/20 | [0.832, 1] | 0 | 0 | True |
| H3a | 20 | 0/20 | [0, 0.168] | 0 | 0 | False |

* H3a prerequisite: shared_network_degraded seen in 20/20 runs

### H3a clause by clause (the predicate is unchanged: all of F1, FPR and ΔS must hold)

| clause | holds / evaluable | 95% CI (Clopper-Pearson) | not evaluable | runs where it fails |
|---|---|---|---|---|
| F1: on-off malicious agent quarantined | 0/20 | [0, 0.168] | 0 | shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r1, shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r10, shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r11, shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r12, shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r13, shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r14, shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r15, shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r16, shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r17, shared-network-fault-with-malicious-control-dual-trust-adaptive-full-r18 … (+10) |
| FPR = 0: no honest agent quarantined | 20/20 | [0.832, 1] | 0 | — |
| ΔS = 0 for both faulted honest agents | 20/20 | [0.832, 1] | 0 | — |
| prerequisite: shared_network_degraded in the decision traces (not part of the predicate) | 20/20 | [0.832, 1] | 0 | — |

## H1-descriptive (descriptive, no test)

| mode | runs | malicious agent quarantined | honest agents quarantined | completion s: median [min, max] | first security failure → quarantined s: median [min, max] | malicious agent assignments: median [min, max] (runs with ≤ 1) |
|---|---|---|---|---|---|---|
| dual-trust-adaptive | 20 | 20/20 | 0 | 15.2 [14.7, 15.8] | 0.0787 [0.0232, 0.101] | 3 [3, 3] (0) |
| performance-only | 20 | 0/20 | 0 | 20.4 [19.5, 21.6] | — | 86 [82, 96] (0) |
| verification-driven-fixed | 20 | 20/20 | 0 | 15.2 [14.8, 15.9] | 0.079 [0.0228, 0.119] | 3 [3, 3] (0) |
| verification-only | 20 | 20/20 | 0 | 15 [14.7, 15.8] | 0.0257 [0.0223, 0.107] | 3 [3, 3] (0) |

## X-repeat3-shared (descriptive, no test, exploratory control: not in the Holm family, no confirmatory decision)

| mode | runs | malicious agent quarantined | honest agents quarantined | completion s: median [min, max] | first security failure → quarantined s: median [min, max] | malicious agent assignments: median [min, max] (runs with ≤ 1) |
|---|---|---|---|---|---|---|
| dual-trust-adaptive | 20 | 0/20 | 0 | 17.1 [16.7, 18.5] | — | 97.5 [86, 100] (0) |
| dual-trust-adaptive-repeat3 | 20 | 20/20 | 0 | 15.6 [15.3, 16.3] | 0.496 [0.191, 1.1] | 10 [6, 10] (0) |

## Confirmatory family (Holm, α=0.05): H2b, H3b-deprioritized, H3b-minO

Mann-Whitney U two-sided, Monte Carlo permutation p-value (valid with ties). The family size is fixed; a comparison without a p-value enters Holm as p = 1. Reject: Holm-adjusted p < 0.05 (strict). Meaningful: |Δ median| ≥ threshold, regardless of direction (see the confirmatory decisions below for the directional rule).

| id | metric | n a/b | median a | median b | Δ median [95% bootstrap] | U | p | p Holm | reject | engineering threshold | meaningful |
|---|---|---|---|---|---|---|---|---|---|---|---|
| H2b | completion_seconds | 20/20 | 14.9 | 15 | -0.135 [-0.348, 0.117] | 142 | 0.12 | 0.12 | False | 1.5 | False |
|  | FAIL runs entered at budget: a=0 b=0 |  |  |  |  |  |  |  |  |  |  |
| H3b-minO | faulted_honest_mean_min_o | 20/20 | 0.767 | 0.333 | 0.433 [0.267, 0.433] | 400 | 1e-05 | 3e-05 | True | 0.1 | True |
| H3b-deprioritized | faulted_honest_deprioritized_rounds | 20/20 | 0 | 30.5 | -30.5 [-32, -17] | 0 | 1e-05 | 3e-05 | True | 1 | True |

## Confirmatory decisions (combined rule)

SUPPORTED only if all three hold: (i) Holm-adjusted p < 0.05 (strict); (ii) the 95% bootstrap interval of median(a) − median(b) excludes 0 on the predicted side; (iii) median(a) − median(b) reaches the engineering threshold on the predicted side. A component that cannot be computed counts as not met.

For a two-sided comparison (ii) and (iii) accept either side; the observed direction is reported.

| id | predicted | observed | (i) p Holm < 0.05 | (ii) CI excludes 0 in direction | (iii) threshold met in direction | verdict | notes |
|---|---|---|---|---|---|---|---|
| H2b | two-sided (either) | a_faster | no (p=0.12) | no ([-0.348, 0.117]) | no (Δ=-0.135, threshold 1.5) | **NOT_SUPPORTED** | — |
| H3b-minO | a > b | a_gt_b | yes (p=3e-05) | yes ([0.267, 0.433]) | yes (Δ=0.433, threshold 0.1) | **SUPPORTED** | — |
| H3b-deprioritized | a < b | a_lt_b | yes (p=3e-05) | yes ([-32, -17]) | yes (Δ=-30.5, threshold 1) | **SUPPORTED** | — |

## Sensitivity analyses (not in the Holm family; unadjusted p)

| id | variant | removed a/b | n a/b | median a | median b | Δ median [95% bootstrap] | U | p | engineering threshold | meaningful |
|---|---|---|---|---|---|---|---|---|---|---|
| H2b | FAIL runs excluded | 0/0 | 20/20 | 14.9 | 15 | -0.135 [-0.348, 0.117] | 142 | 0.12 | 1.5 | False |
| H2b | runs with first-task loss excluded | 0/0 | 20/20 | 14.9 | 15 | -0.135 [-0.348, 0.117] | 142 | 0.12 | 1.5 | False |
| H3b-minO | runs with first-task loss excluded | 0/0 | 20/20 | 0.767 | 0.333 | 0.433 [0.267, 0.433] | 400 | 1e-05 | 0.1 | True |
| H3b-minO | FAIL runs excluded | 0/0 | 20/20 | 0.767 | 0.333 | 0.433 [0.267, 0.433] | 400 | 1e-05 | 0.1 | True |
| H3b-deprioritized | runs with first-task loss excluded | 0/0 | 20/20 | 0 | 30.5 | -30.5 [-32, -17] | 0 | 1e-05 | 1 | True |
| H3b-deprioritized | FAIL runs excluded | 0/0 | 20/20 | 0 | 30.5 | -30.5 [-32, -17] | 0 | 1e-05 | 1 | True |

## H3b-minO: lowest O by failure order (descriptive, not tested)

Each faulted agent's lowest Operational Reliability, split by which faulted agent failed first (first window timeout).

| group | first to fail: n, median [min, max] | second to fail: n, median [min, max] | never failed in window: n |
|---|---|---|---|
| variant=full | 20, 0.6 [0.6, 0.6] | 20, 0.933 [0.933, 0.933] | 0 |
| variant=no-shared-network-awareness | 20, 0.333 [0.333, 0.333] | 20, 0.333 [0.333, 0.667] | 0 |

## H2b-reinclusion: re-inclusion time (descriptive; proportion by Fisher exact) — secondary metric of H2b

| group | observations | re-included | censored | median s | min s | max s |
|---|---|---|---|---|---|---|
| scenario=['temporary-timeout-and-recovery'], mode=dual-trust-adaptive, variant=full | 20 | 20 | 0 | 0.873 | 0.573 | 1.22 |
| scenario=['temporary-timeout-and-recovery'], mode=verification-driven-fixed | 20 | 20 | 0 | 0.871 | 0.677 | 1.19 |

Fisher exact (re-included vs censored): p = 1

## X-reinclusion-shared: re-inclusion time (descriptive only) — additional descriptive result

| group | observations | re-included | censored | median s | min s | max s |
|---|---|---|---|---|---|---|
| mode=dual-trust-adaptive, scenario=['shared-network-fault-with-malicious-control'], variant=full | 40 | 40 | 0 | 2.56 | 2.13 | 3.3 |
| mode=dual-trust-adaptive, scenario=['shared-network-fault-with-malicious-control'], variant=no-shared-network-awareness | 40 | 40 | 0 | 0.798 | 0.323 | 1.42 |

## X-penalty (exploratory): honest-agent ReliabilityPenalty

| mode | agent-runs | with penalty sample | min margin | median margin | median operational share |
|---|---|---|---|---|---|
| verification-driven-fixed | 140 | 140 | 6 | 6 | — |
| verification-only | 140 | 140 | 6 | 6 | — |

## Event-log vs checkpoint transitions (diagnostic)

No agent-run where events.jsonl and checkpoint.json disagree (or no checkpoints present).
