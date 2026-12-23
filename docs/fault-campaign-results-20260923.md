# CP2 bounded-fault campaign: measured results

## Evidence sets and boundaries

The historical 240-run local matrix `formal-20260923-122527-seed24018566`
is unchanged. The new, separate four-mode local matrix is
`results/formal-matrix/formal-20260923-151159-seed24018566` (160 planned,
160 observed). The separate shared-awareness ablation is
`results/shared-network-ablation/shared-awareness-20260923-161059-seed24018566`
(40 planned, 40 observed). These are Windows/JetStream local Agent transport
fault emulations, not independent VM or packet-level network results.

Each of the eight four-mode cells has 20 measured runs. All 160 runs have
matching raw profile, schedule digest, input digest, and status; all were
exposed to the bounded fault and observed post-fault completion. There were
zero launcher failures, zero incomplete transfers, zero invalid audit chains,
and zero honest security quarantines. The fixed-pattern 64 MiB input has one
SHA-256 digest throughout; all runs use 256 KiB chunks and four Agents.
Conditional completion times and completion probability are both reported;
in this campaign all runs completed, so there is no observed failure-censoring
gap, but the distinction must be retained in future campaigns.

| Scenario | Mode | Complete | Median time (ms) | Malicious quarantine recall | Honest FPR | Mean retries |
|---|---|---:|---:|---:|---:|---:|
| Temporary timeout + recovery | Performance-only | 20/20 | 18,103.5 | N/A | 0 | See run-level data |
| Temporary timeout + recovery | Verification-only | 20/20 | 18,299 | N/A | 0 | See run-level data |
| Temporary timeout + recovery | Verification-driven fixed | 20/20 | 18,910 | N/A | 0 | See run-level data |
| Temporary timeout + recovery | Dual-Trust adaptive | 20/20 | 18,774 | N/A | 0 | See run-level data |
| Shared fault + malicious control | Performance-only | 20/20 | 19,438.5 | 0 | 0 | 26.40 |
| Shared fault + malicious control | Verification-only | 20/20 | 17,719.5 | 1.00 | 0 | 6.30 |
| Shared fault + malicious control | Verification-driven fixed | 20/20 | 18,398.5 | 1.00 | 0 | 6.10 |
| Shared fault + malicious control | Dual-Trust adaptive | 20/20 | 19,480 | 0.10 | 0 | 25.10 |

For the no-malicious temporary-timeout scenario, recall and F1 are
**not applicable**, not zero. Shared-fault precision is 1 when a malicious
Agent was quarantined; performance-only has no positive predictions, so its
precision is not applicable. Each FPR denominator includes all honest Agents,
including the runner-added `healthy-extra-3` in the temporary scenario.
All modes preserve the final file digest. The raw and derived metrics,
including IQR, mean, SD, approximate 95% mean CI, crypto timing, attribution,
retransmitted bytes, allocation, recovery, and trace references, are in
`fault-run-level.csv/json`, `fault-campaign-summary.json`, and
`final-statistics.json` under the new matrix directory.

## Shared-awareness ablation

The 40 ablation runs use Dual-Trust adaptive in both variants and alter only
`enable_shared_network_awareness`; repetitions share the same seed-derived
fault digest and randomized order. Each group has 20/20 completion, sufficient
exposure, valid audit, and zero honest security quarantines.

| Variant | Median time (ms) | A/B operational-score trough, median change | Shared recognition runs | Malicious quarantine recall | Mean retries |
|---|---:|---:|---:|---:|---:|
| Full | 19,594.5 | -0.13 | 20/20 | 0.10 | 25.55 |
| Without shared awareness | 19,489.5 | -0.33 | 0/20 | 0.05 | 25.45 |

This supports a narrow mechanism claim: shared awareness attenuated the
observed operational-score penalty for A/B. It did **not** establish a clear
completion-time, false-positive, retry, or malicious-detection advantage in
these conditions. The 0.10 versus 0.05 recall difference is only one extra
quarantined malicious Agent among 20 runs, not evidence of superiority.

## Policy interpretation and negative result

The fixed mode retains shared-network awareness and does not call security
quarantine merely for transport timeouts. The major difference exposed here
is the malicious-control decision. Fixed and verification-only quarantine the
on-off malicious Agent in 20/20 runs; current Dual-Trust adaptive does so in
2/20. A trace from one non-quarantine Dual-Trust run shows about 105
assignments and 27 rejected results attributed to the malicious Agent; its
sampled Security Trust ends near 0.46 (suspicion near 0.54), below the
configured adaptive quarantine score of 0.58. That is consistent with
interleaved successes diluting suspicion despite repeated authenticated
failures. It is an observed detection gap, not lack of malicious exposure.
Changing the threshold or evidence weighting after seeing these runs would
form a new comparison set and must not be pooled with this or the original
240-run matrix.

The generic study's Mann–Whitney U and Cliff's delta are exploratory,
unpaired, unadjusted for multiple comparisons, and not a claim of causal
superiority. The modes are paired by schedule seed but not by identical
scheduling outcomes. `p > 0.05` is not evidence of equivalence. Local Agent
drop cannot reproduce shared-link queueing, packet loss, TLS reconnection,
or independent-VM resource contention.

## Validation and VM status

The fault-campaign validator reports 160/160 and 20/20 for each ablation
variant, no missing raw run, no invalid audit, and no insufficient exposure.
The full Go suite, full `-race` suite, `go vet`, `go build`, PowerShell parsing,
fault schedule pairing, and `git diff --check` passed. Evidence packaging with
`-FailOnSecret` passed for the two summary bundles. Raw per-run directories
remain separately retained under `results/stage5-live`; the summary ZIPs are
not substitutes for that raw evidence. Linux `bash -n`/`tc` execution could
not run on this Windows host: the available WSL entrypoint returned access
denied. The Linux scripts therefore remain unvalidated on a Linux VM.

Independent VM validation has **not** occurred. The workspace has no
independent VM targets, usable node-specific certificates/credentials, or
approved dedicated netem data interface. `config/vm-campaign.example.json`,
`scripts/vm-preflight.ps1`, `scripts/linux/netem-data-window.sh`, and
`docs/vm-campaign-readiness-20260923.md` provide a fail-closed preparation
path, but Sender/Receiver/Coordinator/NATS remote lifecycle and real mTLS/ACL
negative tests still require provisioning and execution. No local process or
container is labelled as VM evidence.
