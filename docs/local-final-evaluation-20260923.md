# Local CP2 evaluation, 23 September 2026

This is a reproducible **local Windows/JetStream** evaluation, not a VM-to-VM
or mTLS deployment claim. The formal matrix is under
`results/formal-matrix/formal-20260923-122527-seed24018566/`. Its
`matrix-plan.json`, `randomized-schedule.csv`, `run-status.json`, and
`run-level-statistics.csv` allow every reported cell to be traced to a raw
Stage 5 run. The 4 MiB source SHA-256 was
`575F42009C28A230E4326C31B94954D2EC21C1A860CC14F40F045301C06ECA45`
across the modes and scenarios. Each run also records the derived random seed,
configuration digest, ground-truth agent identities, event chain, and audit
MAC. The randomized schedule is deterministic from seed 24018566.

## Formal four-mode result

There were 20 repetitions of each of four modes in each of three scenarios:
240 planned, 240 observed, zero missing/skipped, zero launcher failures. Four
system failures occurred, all in the performance-only persistent-malicious
cell (16/20 completed); the other 11 cells completed 20/20. The detailed
median/IQR, mean/SD/approximate 95% CI, signed event timing, F1, and FPR are
in `final-statistics.md` and `final-statistics.json`. The run-level CSV includes
the failures rather than filtering them out.

| Scenario | Performance-only | Verification-only | Fixed threshold | Dual-trust adaptive |
|---|---:|---:|---:|---:|
| Normal, median completion ms | 7150.5 | 6950 | 6946.5 | 6985 |
| Persistent malicious, completed / 20 | 16 | 20 | 20 | 20 |
| Persistent malicious, F1 | 0 | 1 | 1 | 1 |
| Slow honest, median completion ms | 8750 | 8802.5 | 8795 | 8782.5 |
| Slow honest, FPR | 0 | 0 | 0 | 0 |

The verified modes preserved completion under this malicious fault, while the
performance-only mode failed four times. **This matrix does not demonstrate an
advantage of Dual-Trust over verification-only or fixed-threshold verification**:
all three have F1=1 for persistent-malicious and FPR=0 for slow-honest. It also
does not establish an honest-agent false-positive reduction, because the
comparators made no false positives here. Additional temporary-timeout and
shared-network repetitions would be needed to test that claim. The normal and
slow-honest completion-time differences between Dual-Trust and
performance-only were not significant by the report's unadjusted, approximate
Mann-Whitney test (p=0.914 and p=0.417, respectively). The
persistent-malicious comparison is confounded by four incomplete baseline
runs, so its completion-time p-value must not be treated as a clean speed
advantage. Multiple-comparison adjustment was not applied.

## Sensitivity and reliability

The 16 MiB, 256 KiB chunk scaling campaign at
`results/scaling/scaling-20260923-121408/` completed 15/15: five each for
2, 4, and 8 Agents. Median durations were 8081, 8513, and 8868 ms. More
Agents did not improve local throughput in this setup; 4-Agent and 8-Agent
groups each had a slow timeout/requeue outlier.

The 16 MiB, 2-Agent chunk-size campaign at
`results/chunk-sensitivity/chunk-sensitivity-20260923-121725/` completed
20/20: five each at 64, 256, 1024, and 4096 KiB. Median durations were
16913, 8064, 7142, and 6937 ms, respectively. The 1 MiB group included two
timeout/requeue outliers; its mean and IQR should be read alongside the median.
These five-repeat sensitivity results are exploratory, not conclusive
optimization claims for other networks or hardware.

The 16 MiB coordinator-restart test initially exposed an invariant/provenance
bug in Receiver-attested reconciliation. The failed run is retained at
`results/stage5-live/20260923-122202-coordinator-restart-dual-trust-adaptive-run01/`;
after the fix, the independent rerun at
`results/stage5-live/20260923-122507-coordinator-restart-dual-trust-adaptive-run01/`
passed with a matching file hash. Recovered chunks now carry an explicit
`receiver_attested_recovery` reason instead of being falsely attributed to an
Agent receipt.

## Measurement and security boundaries

The new Receiver crypto timer is available for 236/240 formal runs; the four
incomplete baseline runs have no successful final verification and are N/A.
It measures v2 streaming chunk BLAKE3 writes,
chunk HMAC verification, and final BLAKE3 writes. It excludes disk and network
I/O, transport TLS, assignment/receipt/status MACs, and v3/v4 paths. Incomplete
or old runs are N/A, not zero. A version-5 Coordinator checkpoint is HMAC
authenticated with domain separation and the local monitor labels old unsigned
snapshots as unauthenticated. A compromised Coordinator/key can still rewrite
evidence; a valid old checkpoint or event-log prefix can be rolled back without
an external trusted anchor. Stage 5's `result.json` and derived statistics are
not independently sealed; the event chain/MAC can be independently verified.

The local runner uses localhost services and does not establish independent VM
identity, external network degradation, or mTLS. JetStream is at-least-once,
not end-to-end exactly-once.
