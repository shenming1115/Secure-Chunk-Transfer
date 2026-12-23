# Provenance-v2 live NATS confirmation — 2026-09-24

## Scope and evidence boundary

This is CP2 repository work only. No CP1 documents, original frozen plan, or historical 240/160/40/400-run results were modified. No independent VMs were deployed. All new executions use **localhost TCP HTTP and real NATS/JetStream**.

Sender, Receiver and Coordinator are production command executables. Agents are isolated **test-only subprocesses wrapping the production `agent.Worker`**, with real targeted JetStream consumption/publication and signed one-second heartbeats. This verifies the real transport and verification/scheduler boundary; it is not a claim that the production Agent command's complete subscription/reconnect implementation was newly certified. No new injection control is linked into production commands.

Current build revision: `cp2-provenance2-live-r2-20260924` (test injector timing correction after the r1 gates below). Policy remains `dual-trust-provenance-v2`, config version `dual-trust-v5-provenance2`, receipt protocol 4, content claim protocol 3. Scheduler weights, quarantine thresholds, windows, decay and recovery settings are unchanged.

## Implementation and discovered live defect

| Files | Change |
|---|---|
| `scripts/run-formal-matrix.ps1`, `scripts/run-stage5-live-windows.ps1` | Explicit opt-in provenance branch; historical runner branches are preserved. |
| `scripts/run-provenance-live-cell.ps1` | Builds isolated binaries, creates fresh cell IDs, secures an external runtime directory, records binary/config hashes, invokes the test-only live adapter. |
| `internal/liveexperiment/live_test.go` | Starts actual processes; deterministic test-only injection; checks effective task, manifest, policy, trust-store and receipt identities; authenticates checkpoint/audit and re-verifies actual wire proofs. |
| `internal/liveexperiment/comparison_test.go` | Normalized scheduler digest masks only `policy_version`, `require_provenance`, `evidence_destination`; rejects threshold/window drift. |
| `internal/liveexperiment/resources_*_test.go` | Measures process CPU and available Windows working-set observations, without production instrumentation. HTTP body bytes are counted in the Agent test transport. |
| `cmd/receiver/main.go`, `internal/scheduler/evidence_policy.go` | Safe Receiver public-key ID/digest and build attestation; Coordinator Receiver trust-store generation/digest. No private values logged. |
| `internal/scheduler/scheduler.go`, `internal/scheduler/invariants.go` | Explicit verified Receiver reconstruction source; invariant distinguishes reconstruction from an Agent delivery. |
| `internal/agent/receiver_key_lifecycle_test.go` | Durable key loading, overlap, retirement, checkpoint pending-lease handling, and reconstruction-invariant regression tests. |
| `scripts/test-provenance-live-gates.ps1` | Full required checks plus ten real NATS gates and bundle secret/schema checks. |
| `scripts/run-provenance-confirmation.ps1`, `scripts/summarize-provenance-confirmation.ps1` | Frozen-plan runner, paired shuffled schedule, append-only status records, failure-inclusive summaries and conditional statistics. |
| `.gitignore` | Excludes the restricted `.private-live` runtime, which is not a publishable evidence bundle. |
| `internal/evidence/bound.go` | Explicit `cp2-provenance2-live-r2-20260924` build revision; no scoring-formula change. |
| `config/experiments/provenance2-confirmation-plan-r02.json`, `*-r03.json` | New prospective freezes; original plan remains unchanged. R02 was invalidated and retained, not pooled into r03. |
| `scripts/verify-provenance-campaign-evidence.ps1` | Post-execution independent audit/schema/protocol/secret verification; not a transfer or frozen-analysis change. Writes new validation artifacts only. |

The first v4 live run reached legitimate Receiver erasure reconstruction, then exited with `runtime invariant violation: chunk 2 completed without accepted agent identity`. `applyLegacyResult` already deliberately cleared `AssignedAgent` for shards satisfied by a verified group receipt, but `ValidateInvariants` did not recognize that completion path. The earlier HTTP component smoke did not execute the Coordinator runtime invariant.

The correction records `ReconstructedFrom` **only after receipt verification** and checks that its source is a verified completed chunk in the same authenticated erasure group. A reason string alone is insufficient. It does not award a delivery or security success to an Agent for the reconstructed shard. Both prospective conditions use this common correction; the Reed–Solomon algorithm and scheduler scoring are unchanged. Old raw evidence and old checkpoint files are not rewritten. V4 results from the new common build must not be pooled with a pre-fix build as though implementation were identical.

### Retained development failures

All are under `results/provenance-live/`, with separate `.cell.json` and `.test.log` sidecars. Each failed run has its own result and raw safe logs:

| Run ID | Scenario | Outcome |
|---|---|---|
| `live-provenance2-20260924-110659-201-0330225c` | v4 clean | Invariant exit; audit valid, incomplete final file. |
| `live-provenance2-20260924-110719-089-7062606f` | v4 corruption | Same early exit prevented the quarantine gate. |
| `live-provenance2-20260924-110726-968-47e7a251` | v4 forged victim | Early exit prevented full forgery exposure/rejection gate. |
| `live-provenance2-20260924-110734-737-cf529e71` | v4 restart | Same invariant failure after restart. |
| `live-provenance2-20260924-110743-126-d3b1cf35` | v4 rotation | Early exit prevented observation of both signing keys. |

No failed run was overwritten by a retry. Earlier exploratory successes remain separate from the final pinned gate set.

## R1 live gates and actual verification (timing qualification below)

Original gate record: `results/provenance-live-validation-20260924-111742/gates.json`. Its raw PASS records are retained, but its forged-result timing gate was subsequently found incomplete. It must not authorize a new formal campaign.

| Path | Scenario | R1 pinned run ID | Result |
|---|---|---|---|
| v3 encrypted root | clean | `live-provenance2-20260924-112045-957-26d40ea8` | PASS, 64 verified proofs |
| v3 encrypted root | authenticated corruption | `live-provenance2-20260924-112102-421-50515af6` | PASS, 2 integrity failures, quarantine, recovery |
| v3 encrypted root | forged honest victim | `live-provenance2-20260924-112109-484-53c80dbf` | PASS, 100 rejections, honest S=1 |
| v3 encrypted root | Receiver restart | `live-provenance2-20260924-112116-457-c7963846` | PASS, same signing key |
| v3 encrypted root | Receiver rotation | `live-provenance2-20260924-112123-928-883c307c` | PASS, 4 old-key + 60 new-key proofs |
| v4 encrypted erasure root | clean | `live-provenance2-20260924-112131-823-a1efa3a2` | PASS, 64 verified proofs |
| v4 encrypted erasure root | authenticated corruption | `live-provenance2-20260924-112143-344-6d7eac41` | PASS, 2 integrity failures, quarantine, recovery |
| v4 encrypted erasure root | forged honest victim | `live-provenance2-20260924-112155-269-5190f42b` | PASS, 100 rejections, honest S=1 |
| v4 encrypted erasure root | Receiver restart | `live-provenance2-20260924-112207-355-3a5f2436` | PASS, same signing key |
| v4 encrypted erasure root | Receiver rotation | `live-provenance2-20260924-112219-408-d1acfbde` | PASS, 4 old-key + 60 new-key proofs |

All ten: final SHA-256 `5991ea6877ba86b76bf98ff5cfea111a4dbec159c3e85b8ebba0992bcbdafec3`, valid Coordinator audit chain/MAC, zero post-quarantine assignments. Persistent gate corruption can quarantine at two severe consecutive failures under the **existing adaptive rule**; repeat3 is not a promise to wait for exactly three in every pattern. The formal intermittent scenario is not replaced with this stronger gate scenario.

Actual commands run, with logs in the validation directory:

```powershell
pwsh -NoProfile -File scripts/test-provenance-live-gates.ps1
# This executes:
gofmt -w <changed Go files>
go test ./... -count=1
go test -race ./... -count=1
go vet -mod=readonly ./...
go build -mod=readonly ./...
git diff --check
```

All passed. Focused lifecycle/invariant/normalization tests passed. Changed PowerShell files parsed successfully. Existing experiment schema validation passed for all ten gates. Audit/evidence/identity/crypto/secret-related regression tests passed. Exact-value bundle scans against generated private/session/audit keys and fixture plaintext passed without printing sensitive matches. Race tests cover the Go suite; live process executables are normal, not race-instrumented, binaries.

Reproduce a fresh live smoke through the requested existing entry point:

```powershell
pwsh -NoProfile -File scripts/run-formal-matrix.ps1 -ProvenanceLiveGate -ProvenancePath v4-encrypted-erasure-merkle-root -ProvenanceScenario forged-victim -Seed 24018566
```

Each bundle contains `*-command.json` with the **exact executed** local addresses and file paths. Secret values never appear in those commands. `requested-effective.json`, Coordinator `provenance_policy`, Receiver `receiver_evidence_policy`, authenticated checkpoint checks and actual task/receipt proof checks jointly verify the effective settings; they are not merely copied request labels.

## Receiver receipt key lifecycle

The Ed25519 receipt key is separate from any X25519 session-envelope key. It is supplied by a durable private key file; it is not generated on Receiver startup and is not embedded in a checkpoint or bundle.

1. **Restart:** four first results are held after receiving old-key receipts. Receiver is stopped/restarted on the same output/ledger with the same key file and ID. Held receipts remain verifiable; subsequent receipts also verify.
2. **Rotation overlap:** preload a trusted public snapshot containing `receiver-old-key` and `receiver-new-key`; restart Receiver with the new private file and ID. Both v3/v4 live gates verified four pre-restart receipts and sixty new-key receipts. Runtime metadata records the public trust-store generation/digest and actual signing identity.
3. **Retirement:** the focused test marks the old public record revoked at an explicit timestamp and increments generation. Live admission uses current time, rejects old/unknown keys, and does not lower the reporting Agent's S or security-quarantine it. Historical signature verification at an authenticated pre-retirement time remains possible using the retained public record; that does **not** reauthorize it for current assignments.
4. **Checkpoint/reconfiguration:** Receiver receipt signing and Coordinator Receiver evidence trust stores are startup snapshots, not hot-reloaded. To change the Coordinator trust snapshot, restart it with the new public file. Checkpoint load clears pending lease bindings; an old pending result cannot invent a new current assignment or security penalty. Keys must be reattached from trusted configuration. Public overlap should be established before switching the Receiver; do not silently mutate a key under an existing ID.

There is no new automatic rotation service. Operators remain responsible for protecting the key files/trust snapshots, choosing an overlap period and preventing rollback across process restarts. Removing private key material too early can prevent an operational rollback; removing old public material prevents standalone historical signature replay. Neither is done by this task.

## Injection and oracle separation

Only the test process reads scenario/seed. Heartbeats omit `ground_truth`; the harness rejects any nonempty scheduler event oracle label. Per-Agent `*-oracle.jsonl` is evaluation-only. No replay or misbinding injection is added to the frozen five scenarios.

- Forged victim: first valid a1 result is held for the declared 250ms target. One hundred unsigned completed-result messages claim its actual tuple, carry an invalid receipt MAC, and omit Agent key ID/signature/request ID. Actual timing and count are retained. These are **unknown-origin rejected forgeries**, never detection of malicious a1.
- Intermittent corruption: a4 flips the first representation byte at assigned-task ordinals 1,6,11,16,...; provenance signs the changed bytes, baseline retains its legacy path. Assigned opportunities are counted; fewer than three are labelled insufficient, not successful detection.
- Temporary network fault: a1/a2's second task GET response is held until its JetStream publication timestamp plus 2100ms. Actual release timestamps are retained. No bad content is synthesized.

The experiment secret, plaintext, manifest/checkpoint and full wire proofs remain in `.private-live/<run-id>` behind a current-user Windows ACL, outside result bundles. Bundles retain public trust anchors and safe proof verification outcomes. **A public bundle alone cannot replay omitted wire proofs**; full replay requires the corresponding restricted archive and appropriate external audit secret. Do not publish `.private-live` as a bundle.

## Frozen prospective study

Original r01 SHA-256 (unchanged): `9c402059fdf9f39c5067104f5d47b541ba355c41164a29ab9a7739c0ec89f0ed`.

New file: `config/experiments/provenance2-confirmation-plan-r02.json`.
SHA-256: `fa001808ed7aca3ec6b80eec3824f0a9160460a9018b7b0cd6b53fec7134ef7e`.
Frozen source/config/script fingerprint: `b49a46be88a6bc37659855c92630e3dd0dcc8ac5aceac099f2b9880a87590710` (146 file hashes retained in the plan).

Still 2 paths × 2 conditions × 5 scenarios × 20 repetitions = 400 scheduled runs. Seeds 24018566–24018585 are paired across conditions. Scheduler-only normalized comparison digest masks exactly the three declared treatment fields, not thresholds/windows. Actual public keys, binary hashes and configuration digests remain visible separately; fresh session identities and ports are explicitly recorded nuisance variables.

Execution command:

```powershell
pwsh -NoProfile -File scripts/run-formal-matrix.ps1 -ProvenancePlan config/experiments/provenance2-confirmation-plan-r02.json -ProvenanceGates results/provenance-live-validation-20260924-111742/gates.json
```

Fresh matrix: `formal-provenance2-20260924-112353-seed24018566`.
PowerShell 7.6.5 / .NET 10.0.11. `matrix-plan.json` and `randomized-schedule.csv` were materialized before execution. `run-status.jsonl` and runner logs are append-only. The final actual counts are reported in the completion section below, not inferred from planned count.

## Limits on conclusions

- This study compares an identity/provenance **treatment bundle** on a common corrected build, not isolated scoring weights or proof that Dual-Trust beats every simpler verifier.
- Timing and goodput are conditional on completed transfers; failed scheduled runs remain in completion-rate denominators. Low fault exposure is censored and retained.
- CPU includes the test Agent adapter. HTTP byte metrics count measured bodies, not all TCP/IP headers. An unavailable working-set measurement is null, not fabricated zero.
- Hash chain/MAC is tamper-evident within the trusted key/verification boundary, not immutable under Coordinator/key compromise. JetStream is at-least-once, not end-to-end exactly-once.
- The old HTTP component smokes remain component evidence, not retrospectively labelled NATS or formal evidence.
- **Independent VM-to-VM, mTLS and netem validation remains pending.**

## Completion record

The r02 matrix was **halted**, not completed: 400 planned, 36 observed, 36 transfers completed, 364 skipped. Formal evidence valid = **0 for the campaign**, because an injector implementation mismatch was discovered. Full inventory: `results/formal-matrix/formal-provenance2-20260924-112353-seed24018566/execution-halt.json`. The original run-status stream has 35 records; cell 36 finished after the matrix parent was stopped and is explicitly recovered in the halt inventory. All raw results remain intact.

Inspection of actual oracle timing found `forgery_hold_ms=471` in the v4 r1 gate and `333` in formal cell 019. Waiting for every synchronous JetStream publish acknowledgement in the injection loop extended the intended 250ms legitimate-result barrier. The original checks verified count/rejection/safety but omitted injection submission deadline; raw PASS therefore did not establish frozen-schedule conformance.

R2 uses absolute 1ms publication slots and bounded asynchronous JetStream publish futures. It releases the legitimate result at the 250ms target independently of ACK latency, then verifies all durability acknowledgements. It records submission duration, acknowledgements, actual release duration and deadline overrun. A submission overrun is insufficient exposure and cannot pass the strict forged-victim gate. Windows timer wake-up jitter is measured, not presented as exact hard-real-time delivery.

First r2 diagnostic: `live-provenance2-20260924-113323-297-284e7828` (v4 forged victim), PASS; 100 submissions in 99ms, 100 acknowledgements, no submission overrun, release measured 253ms. This is a diagnostic smoke, not a replacement formal sample. A new prospective revision and revalidated gates are required before another formal matrix.

## R2 revalidation and r03 execution

All required commands were **actually rerun** after the injector correction: gofmt, full tests, race, readonly vet/build, PowerShell syntax and diff checks, audit/evidence/secret regression tests. All passed. New authoritative gate file: `results/provenance-live-validation-20260924-113415/gates.json`. All ten new bundles also passed existing result-schema validation and exact-value secret/plaintext scans. Receiver event chains/MACs were additionally verified with the production analyzer for all ten (`receiver-audit-validation.json` in each bundle).

All run IDs in this table start with `live-provenance2-20260924-`:

| Gate | v3 suffix | v4 suffix | Outcome |
|---|---|---|---|
| clean | `114032-114-e0f29524` | `114147-246-e22312ac` | PASS |
| authenticated corruption | `114056-336-772abcd5` | `114200-016-2d007e1b` | PASS |
| forged victim | `114108-510-c5403cb5` | `114212-730-51254775` | PASS; 100 sent/ACKed/rejected each; actual release 250ms each |
| Receiver restart | `114121-045-86dd2504` | `114225-477-a4ed4e4d` | PASS |
| Receiver key rotation | `114133-989-143e71d2` | `114238-732-e9a12082` | PASS |

The forged-message submission windows were 100ms (v3) and 99ms (v4), with no deadline overrun. The old r1 gate record was not overwritten or used to authorize this campaign.

New immutable plan: `config/experiments/provenance2-confirmation-plan-r03.json`, SHA-256 `238ae27a0148b619d39e512f0522d490cde59ed9be1cac080c20fbc92e8d2983`; frozen source/config/script fingerprint `03dc1941065f2e3971d9fca59e200cc2beccfdb198d1f34f9267db7da5c74a0f`. Same 400-cell design; the revision changes injection implementation/build, not scoring weights, thresholds, intensity or post-outcome analysis definitions.

Actual launch:

```powershell
pwsh -NoProfile -File scripts/run-formal-matrix.ps1 -ProvenancePlan config/experiments/provenance2-confirmation-plan-r03.json -ProvenanceGates results/provenance-live-validation-20260924-113415/gates.json
```

Fresh matrix ID: `formal-provenance2-20260924-114327-seed24018566`. Execution and the frozen statistics script completed with exit code 0: **400 planned, 400 observed, 400 completed, 0 launcher failures/timeouts/skips**. No sample from the aborted r02 campaign is reused.

Completion time is measured from Coordinator process start to its exit, not key generation/preparation time. Public bundle proof counts represent checks against the restricted wire archive at run validation time. Same-account localhost identities do not demonstrate OS/VM key isolation. These limitations apply even when all cryptographic checks pass.

## R03 actual results

Authoritative outputs in `results/formal-matrix/formal-provenance2-20260924-114327-seed24018566/` are `matrix-plan.json`, `randomized-schedule.csv`, `run-status.jsonl`, and `provenance-statistics.json`. The statistics contain every run's outcomes, every condition's median/IQR/mean/SD/normal-approximation 95% mean CI, goodput, CPU/body-byte measurements, paired bootstrap comparisons, and secondary Mann–Whitney U/Cliff's delta. No duration or failed run was filtered to improve a comparison.

All **20 path × condition × scenario groups** have 20 planned/observed/completed runs, 20 structurally valid harness evidence bundles, and 0 invalid/missing bundles. Completion probability is 20/20 per group. There are **4 insufficient-exposure runs**, overlapping the structurally valid count: 396 sufficiently exposed runs and 4 retained/censored runs. Structural evidence validity does not imply correct attribution or adequate attack exposure.

| Path | Condition | Intermittent malicious quarantines / planned | Sufficient exposure | Insufficient cell suffixes |
|---|---|---:|---:|---|
| v3 root | historical repeat3 | 20/20 | 20 | none |
| v3 root | provenance-v2 | 19/20 | 19 | `cell134` |
| v4 erasure root | historical repeat3 | 17/20 | 17 | `cell223`, `cell244`, `cell246` |
| v4 erasure root | provenance-v2 | 20/20 | 20 | none |

Every suffix has prefix `live-provenance2-formal-provenance2-20260924-114327-seed24018566-`. Each insufficient run had only two injected corruption opportunities, was retained, and was not replaced. Other scenarios have zero insufficient runs. No injection submission deadline overrun occurred in any of the 400 runs.

### Rejection versus attribution versus quarantine

- Each condition received 4,000 test forgeries (40 runs × 100). **Provenance-v2 rejected all 4,000**, with no victim security failure, S reduction, or quarantine. Their claimed a1 identity remains **unknown/unattributed**, not a detected malicious a1.
- Historical repeat3 also refused the forged completion, but **all 40 baseline forged-victim runs recorded one erroneous a1 SecurityFailure**. Deduplication prevented the 99 repeated messages from becoming 99 additional penalties. Final S recovered to 1 in 33 runs, illustrating why final S alone misses evidence contamination. The other seven ended below 1 (minimum v3 0.716061; v4 0.710000).
- Both conditions have **zero honest quarantines: 0/760 honest Agent-run observations each**, including forged-victim. Therefore the observed quarantine FPR is 0 in both; this is not evidence of an FPR improvement.
- Clean, slow-honest and temporary-network-fault runs had no honest security-failure contamination. Timeout/network consequences remain operational; recovery does not invent authenticated integrity evidence.
- Provenance-v2 recorded **119 authenticated integrity events**, leading to 39/40 intermittent malicious quarantines (the missing quarantine is the disclosed insufficient-exposure v3 run). Conditional first-authenticated-failure-to-quarantine latency medians: v3 **990.05ms, n=19**; v4 **1124.63ms, n=20**. These medians exclude the censored run and are not all-run detection guarantees.
- Oracle quarantine precision is 1 in the four malicious groups. Recall is respectively 1, 0.95, 0.85, 1 in the table above; F1 is 1, 0.974359, 0.918919, 1. With no malicious Agent oracle, precision/recall/F1 are `not_applicable` (JSON null), not artificial perfect scores.
- Baseline `attributable_quarantine_recall=0` in the frozen machine output means **zero provenance-classified events**, not that its oracle quarantines were all incorrect. Baseline authenticated attribution/latency is **not established / not_applicable** under this stronger evidence standard. Keep that distinction when presenting the frozen field.
- **Zero new assignments after quarantine across all 400 runs.** Assignments after rejecting an unknown message are allowed and are not post-quarantine assignments.

The frozen `message_rejection_events` counter counts provenance rejection events. Its baseline zero is **not zero rejected messages**: legacy rejection appears as `result/status=ignored`, first `invalid receiver receipt`, then `duplicate result ignored`. Similarly, `unknown_attribution_events` includes late/misbound legitimate traffic as well as forgeries (4,017 events in strict forged-victim runs); it is not the injected-forgery count. Raw events and the separate oracle must be used together, not interchangeable event counters.

### Recovery and assignment counts

L = historical repeat3; P = provenance-v2. Values are **L / P**, totals across 20 runs in each group. `Reassignments` are scheduler events; `retry attempts` count actual repeated chunk assignments, so erasure reconstruction can make these different.

| Path / scenario | Retry attempts | Reassignment events | Assignments after first rejection | Victim assignments after first rejection |
|---|---:|---:|---:|---:|
| v3 clean | 0 / 0 | 0 / 0 | 0 / 0 | n/a |
| v3 slow-honest | 0 / 0 | 0 / 0 | 0 / 0 | n/a |
| v3 temporary-network-fault | 32 / 28 | 32 / 28 | 66 / 112 | n/a |
| v3 forged-victim | 20 / 0 | 20 / 0 | 1244 / 1225 | 334 / 238 |
| v3 intermittent-malicious | 60 / 59 | 60 / 59 | 1198 / 1196 | n/a |
| v4 clean | 0 / 0 | 0 / 0 | 0 / 0 | n/a |
| v4 slow-honest | 0 / 0 | 0 / 0 | 105 / 0 | n/a |
| v4 temporary-network-fault | 5 / 5 | 34 / 30 | 185 / 103 | n/a |
| v4 forged-victim | 3 / 0 | 24 / 0 | 1242 / 1229 | 336 / 273 |
| v4 intermittent-malicious | 0 / 0 | 57 / 60 | 1193 / 1196 | n/a |

All runs with actual retries completed; all v4 reconstructed files matched the original digest, including recovery without a repeated chunk attempt. `selective_recovery_success` is null when the frozen retry-attempt denominator is absent; do not convert that null to failed reconstruction. The after-rejection counter also includes harmless late/duplicate results and depends on when rejection occurs; it is not a pure fault-rate metric.

### Completion time and measured cost

Milliseconds below are conditional on completed runs; all planned runs happened to complete in this campaign, so each duration group has n=20. Failure-inclusive completion denominators remain 20. Values are **L / P**.

| Path / scenario | Median ms | IQR ms | Mean ms | SD ms |
|---|---:|---:|---:|---:|
| v3 clean | 2482.5 / 2639.5 | 81.75 / 119.00 | 2521.65 / 2814.05 | 203.54 / 586.52 |
| v3 slow-honest | 2662.0 / 2678.5 | 182.25 / 103.50 | 2853.80 / 2706.35 | 440.61 / 358.27 |
| v3 temporary-network-fault | 3274.0 / 3289.5 | 186.25 / 379.75 | 3414.85 / 3506.05 | 444.89 / 422.04 |
| v3 forged-victim | 3572.0 / 2637.5 | 345.00 / 377.25 | 3781.85 / 2863.10 | 416.14 / 435.55 |
| v3 intermittent-malicious | 2589.5 / 2674.5 | 360.00 / 372.00 | 2734.10 / 2812.15 | 468.34 / 535.05 |
| v4 clean | 2777.0 / 2859.0 | 561.75 / 134.25 | 2965.05 / 2910.10 | 552.97 / 252.36 |
| v4 slow-honest | 2998.5 / 3262.0 | 699.75 / 611.50 | 3175.55 / 3355.85 | 520.04 / 715.26 |
| v4 temporary-network-fault | 3414.5 / 3353.5 | 386.25 / 135.50 | 3680.30 / 3495.90 | 581.28 / 341.56 |
| v4 forged-victim | 3768.0 / 3026.0 | 186.25 / 834.75 | 4234.75 / 3222.10 | 1213.36 / 524.51 |
| v4 intermittent-malicious | 2974.5 / 2960.0 | 859.75 / 990.50 | 3253.75 / 3485.90 | 646.17 / 1109.58 |

Prespecified paired bootstrap (10,000 draws) mean differences P−L:

- v3 forged victim: **−918.75ms**, 95% interval **[−1160.50, −670.45]**; secondary U=28, Cliff's delta=−0.86, approximate p=0.00000350.
- v4 forged victim: **−1012.65ms**, interval **[−1649.15, −517.75]**; secondary U=69, delta=−0.655, approximate p=0.000415.
- v3 clean: **+292.40ms**, interval **[31.60, 610.60]**. This is measured overhead, not a speed improvement.
- The other seven paired time intervals cross zero. Secondary p-values are exploratory, unadjusted for ten comparisons, not exact small-sample tests. A zero-width empirical completion bootstrap interval when all runs succeed is not a guarantee of future 100% completion.

Clean-run median total process CPU: v3 **6851.56 / 7078.13ms**, v4 **7179.69 / 7242.19ms**. Median measured HTTP request+response bodies: v3 **8,725,755 / 9,060,948 bytes**, v4 **8,740,711 / 9,172,658 bytes**. These include the identity/proof treatment bundle and test Agent wrapper; they do not isolate cryptographic instruction cost. Full per-group goodput and CPU distributions and per-run retry-body bytes are in the JSON. Unavailable peak working-set observations remain null, not zero; no complete-memory-overhead claim is made.

The evidence supports **preventing forged victim attribution and avoiding its unnecessary retry cost in this declared local scenario**, while preserving authenticated-integrity quarantine. It does not establish universal speed superiority, improved honest-quarantine FPR here, or superiority over verification-only/fixed-threshold policies not included in this two-condition matrix.

## Final independent validation

Post-execution command (the verifier is not part of transfer timing):

```powershell
pwsh -NoProfile -File scripts/verify-provenance-campaign-evidence.ps1 -MatrixDirectory results/formal-matrix/formal-provenance2-20260924-114327-seed24018566
```

Independent verification **completed with exit code 0: 400 planned, 400 checked, 400 valid**. All 400 passed each of Coordinator chain/MAC, Receiver chain/MAC, existing result-schema validation, observed result/receipt/content-proof versions, and exact generated-secret/fixture-plaintext scanning. Output: `independent-evidence-validation.json`, plus separate `independent-coordinator-audit.json` and `independent-receiver-audit.json` in each bundle. Verifier SHA-256: `8cad72b02bc5fd925d01c89d0327d4974343713219f90ee1e7fdd0cf10242a9f`. This supplementary verifier does not alter the frozen statistical definitions or existing results.

Observed wire versions: all Agent results use envelope v2; historical v3-path receipts use v1, historical v4-path receipts use v2, and both provenance conditions use receipt v4 with content-claim v3. Manifest/storage v3/v4 is a different version dimension from receipt/envelope protocol; no legacy fallback was observed. Actual raw signatures/MACs were verified by the frozen Go adapter during each run; the independent postprocessor separately verifies protocol observations and both audit streams. Public bundles contain public key identities, not the restricted raw proof/capability archive.

End-of-campaign source check: all **146 frozen file hashes unchanged**; r01 and r03 plan digests match the values above. `git diff --check` returned 0 (line-ending warnings only); the added post-verifier passed PowerShell AST syntax validation. No Go source changed after the authoritative r2 full test/race/vet/build gate.

Historical conclusions need a qualification, not rewritten evidence: past quarantine accuracy and successful reconstruction do not establish resistance to identity-spoofed receipt attribution. The original policies/results remain baselines. New source build, strict identity and bound receipt/content protocols are an explicitly different treatment. **Independent VM-to-VM, mTLS and netem validation remains pending.**
