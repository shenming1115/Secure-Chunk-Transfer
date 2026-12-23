# CP2 Evaluation Results

This document records the reproducible local evaluation executed on 10 August
2026. It is separate from the CP1 proposal. The experiments use a deterministic
1 MiB source file, 256 KiB chunks, two Agents, seed `24018566`, fixed local
network conditions, and authenticated event-chain/HMAC validation. These are
local-process results; they are not VM-to-VM evidence.

## Formal four-mode matrix

The matrix contains 480 planned and 480 observed runs: four scheduler modes,
six scenarios, and 20 repetitions per mode/scenario. Failed and `MANUAL_CHECK`
runs are included in the statistics rather than removed. The complete machine-
readable report is in `results/formal-matrix/formal-20260809-201550-seed24018566/`.

| Scenario | Mode | Pass/Fail | Median ms | IQR ms | Mean ms | SD ms | 95% CI ms | F1 | FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| normal | performance-only | 20/0 | 7787.5 | 139 | 7857.8 | 223.8 | 7759.7–7955.9 | — | 0 |
| normal | verification-only | 20/0 | 7703.0 | 69 | 7705.1 | 56.7 | 7680.2–7729.9 | — | 0 |
| normal | fixed verification-driven | 20/0 | 8080.5 | 52 | 8075.7 | 50.5 | 8053.6–8097.8 | — | 0 |
| normal | dual-trust adaptive | 20/0 | 7638.0 | 401 | 7551.8 | 203.1 | 7462.8–7640.8 | — | 0 |
| slow-honest | dual-trust adaptive | 20/0 | 9272.5 | 29 | 9277.8 | 33.9 | 9262.9–9292.7 | — | 0 |
| temporary-timeout | dual-trust adaptive | 15/5 | 10052.5 | 1841 | 9543.6 | 830.8 | 9179.5–9907.7 | — | 0 |
| shared-network-degradation | dual-trust adaptive | 20/0 | 11884.5 | 371 | 11949.2 | 232.3 | 11847.4–12051.0 | — | 0 |
| persistent-malicious | dual-trust adaptive | 20/0 | 7784.5 | 131 | 7773.9 | 74.4 | 7741.3–7806.4 | 1 | 0 |
| on-off-malicious | dual-trust adaptive | 20/0 | 7626.5 | 331 | 7544.2 | 173.1 | 7468.3–7620.1 | 1 | 0 |

The full table for every mode/scenario is in `final-statistics/final-statistics.md`.
Mode comparisons include Mann–Whitney U, approximate p-value, and Cliff’s delta
in `final-statistics/study-analysis.json` under
`comparisons_vs_performance_only`.

## Honest-agent false-positive experiment

The separate dual-trust experiment ran 20 repetitions for each honest scenario.

| Scenario | Runs | Passes | FPR | Honest quarantine | Unnecessary retries | Completion failure |
|---|---:|---:|---:|---:|---:|---:|
| slow-honest | 20 | 20 | 0 | 0 | 40 | 0% |
| temporary-timeout | 20 | 15 | 0 | 0 | 20 | 25% |
| shared-network-degradation | 20 | 20 | 0 | 0 | 94 | 0% |

The result is `results/honest-fp/honest-fp-20260809-213140-seed24018566/`.
Temporary timeouts are therefore represented as operational completion impact,
not security quarantine evidence.

## Core ablation study

The six requested profiles were planned across four scenarios with three
repetitions per profile/scenario (72 planned; 70 observed and 2 missing/failed
launcher records). The full proposed profile
and five component removals use the same source, seed, scheduler entry point,
and evidence validation. The ablation report is in
`results/core-ablation/core-ablation-20260810-093531-seed24018566/` and includes
all failed/MANUAL_CHECK rows, final statistics, and honest-agent summaries.

## Scaling and chunk sensitivity

- Scaling: 2, 4, and 8 Agents, five normal-transfer repetitions per size; 15/15
  runs completed successfully. Results: `results/scaling/scaling-20260810-095313/`.
- Chunk sensitivity: 64, 256, 1024, and 4096 KiB, five repetitions per size;
  20/20 runs completed successfully. Results:
  `results/chunk-sensitivity/chunk-sensitivity-20260810-095558/`.

## Local multi-process distributed-node emulation

The implementation now includes
`scripts/run-local-multiprocess-emulation.ps1`. It starts an isolated
NATS/JetStream server, Sender, Receiver, Coordinator, and each Agent as
separate Windows processes with dynamically allocated ports, independent
identities, state directories, ledgers, checkpoints, event logs, PIDs, and
fault profiles. Readiness is health/heartbeat based, cleanup is scoped to the
current run, and failed/error runs remain in the evidence directory.

The executed 2-Agent representative run contains 12/12 PASS scenarios:
normal, persistent malicious, on-off malicious, tampered chunk, metadata
tampering, replay, forged completion, wrong-Agent identity, slow honest,
temporary timeout, shared-network degradation, and Agent restart. Receiver
restart, Coordinator checkpoint restart, NATS reconnect, probation labels,
maximum/oversized chunk checks, malformed/unknown-key rejection, and concurrent
assignments were also exercised in a second 12-scenario run (8 PASS, 2
expected coordinator-fail-closed results for duplicate/stale timing before the
out-of-order fix, and 2 expected readiness-rejection results for malformed and
unknown-key manifests). Duplicate/out-of-order and stale-assignment were then
rerun after the coordinator final-state race fix and passed with hash and audit
validation. Separate normal topologies with 4 and 8 Agents passed.

The consolidated, secret-scanned bundle is
`results/mp-evidence-final2.evidence.zip`. Its exact claim boundary is
**local multi-process distributed-node emulation**: it increases confidence in
process isolation, coordination, restart recovery, replay handling, and fault
classification, but it is not independent VM/network deployment. Real
cross-VM validation remains future work.

## Interpretation boundary

These results support implementation feasibility and local comparative analysis.
They do not support a VM-to-VM deployment claim, because the requested VM study
was intentionally not executed in this work session. CP2 should report the
formal matrix as local evaluation evidence and reserve VM/network-emulation
claims for a separately captured deployment bundle.
