# CP1 Proposal to Implementation: 10 Enhancements

This implementation keeps the CP1 research contribution unchanged: authenticated
chunk verification becomes scheduler feedback for reliability profiling,
temporary quarantine, and selective reassignment. The following engineering
enhancements make that design testable and safer without claiming production
readiness.

| # | Enhancement | Implementation evidence | Improvement over the CP1 document |
|---|---|---|---|
| 1 | Cryptographic assignment and receipt identity binding | Coordinator signs the file/session/chunk/attempt/target-agent assignment. Receiver verifies that token before signing a receipt that binds file version, session, chunk, attempt, actual agent, result, nonce, digest, and final-file state. | The proposal binds manifest context; the implementation additionally prevents agent framing on targeted assignments and prevents a valid receipt from one agent/attempt being reused for another assignment. Shared-queue fallback cannot provide the same per-agent attribution guarantee. |
| 2 | NATS authentication, TLS, ACL, and secret loading | All NATS clients accept user/password, token, credentials, CA, and client-certificate flags. `config/nats-server-secure.example.conf` gives per-role subject ACL examples. Shared secrets can come from a protected file or environment variable. | Resolves the proposal's explicit warning that targeted NATS subjects were not a security boundary. Receiver verification remains the final data boundary. |
| 3 | Load- and capability-aware adaptive scheduler | Heartbeats include capacity, in-flight work, capabilities, and maximum chunk size. Scheduler uses EWMA latency/throughput, reliability, availability/load, backpressure, and periodic exploration. | Implements a concrete real-time workload adjustment model beyond the proposal's illustrative scoring description. |
| 4 | Configurable trust policy | JSON configuration controls score weights, EWMA alpha, penalty values, suspicious/quarantine thresholds, quarantine duration, decay, exploration, and per-agent concurrency. | Makes sensitivity analysis and threshold tuning reproducible instead of hard-coding an illustrative policy. |
| 5 | Coordinator checkpoint and resume | Atomic JSON checkpoint stores attempts, pending/completed state, agent profiles, penalties, metrics, and scheduler policy. In-flight chunks are safely returned to pending after restart; `-resume` validates file/session identity. | Adds coordinator crash recovery, which was not specified in CP1, while retaining selective retry semantics. |
| 6 | Optional JetStream durability | Durable stream/consumers, explicit acknowledgements, redelivery, file-backed storage, and reconnect handling are enabled with `-jetstream`. | Replaces best-effort transient messaging with an optional durable experiment path and reduces task/result loss during process interruption. |
| 7 | Streaming and bounded concurrency | Agents stream sender bytes through multipart pipes instead of buffering normal chunks; receiver hashes to a bounded temporary spool before commit. Worker count, maximum chunk bytes, heartbeat capacity, and scheduler backpressure are configurable. | Better supports the proposal's large-file and concurrent-agent goal with bounded memory and controlled parallelism. |
| 8 | Complete evidence and statistics | Coordinator writes synchronized JSONL assignment/result/final events. Metrics include verified throughput, retransmission ratio, retry/requeue/timeout counts, detection and reassignment evidence, per-agent reliability, plus median, IQR, mean, and standard deviation helpers. Receiver final status is HMAC-signed. | Implements the proposal's causal event traces and statistical reporting plan with machine-readable raw evidence. |
| 9 | Full experiment matrix | Windows runner supports all three proposal modes, all fault scenarios, comma-separated file/chunk sizes, agent-count scaling, repetitions, JetStream, checkpoints, and event logs. `-FullMatrix` supplies 64/256/1024 MiB × 64/256/1024/4096 KiB defaults. | Converts the planned CP2 evaluation into a repeatable matrix rather than isolated smoke tests. Running the matrix is still required before making empirical claims. |
| 10 | VM-to-VM controlled-network tooling | Linux build/deployment path, secure NATS example, VM runbook, and `tc netem` apply/clear scripts control delay, jitter, packet loss, and bandwidth. | Directly supports the CP1 plan for Linux VM-to-VM and network-variation experiments; it does not falsely present local results as final VM evidence. |

## Formal research validation added after the CP1 mapping

`run-formal-matrix.ps1` now compares `performance-only`, `verification-only`,
`verification-driven-fixed`, and `dual-trust-adaptive` with a recorded base seed,
experiment ID, policy/config digest, file digest, scenario identity, agent count,
and audit-chain/MAC status. `run-core-ablation.ps1` runs the full proposal and the
five requested component removals. `analyze-honest-fp.ps1` reports false-positive
rate, honest quarantine, recovery latency, unnecessary reassignment, and
completion impact for slow-honest, temporary-timeout, and shared-network faults.

The dual-trust equations and security claim boundaries are documented in
`docs/dual-trust-mathematical-definition.md` and `docs/security-boundaries.md`.
The local crash-point matrix, property-based fuzz targets, CI checks, scaling and
chunk-sensitivity runners, and evidence-bundle packager are available as separate
scripts. The cross-VM item remains deployment evidence to be collected separately;
local smoke results are not labeled as VM results.

## Research mode mapping

- `performance-only`: EWMA performance/load/availability; verification failures do
  not change trust allocation.
- `verification-only`: authenticated failure evidence, avoidance, penalty and
  quarantine; performance is excluded from ranking.
- `verification-driven`: combines both signal families and is the legacy proposed
  name retained for compatibility.
- `verification-driven-fixed`: fixed-threshold verification-driven control.
- `dual-trust-adaptive`: the full proposed dual-trust method.

All modes still require valid receiver receipts and the trusted final BLAKE3
digest. A baseline mode changes scheduling policy, not security acceptance.

## Evidence boundaries

The code and automated tests demonstrate implemented mechanisms. They do not by
themselves prove that the proposed mode is faster, statistically significant, or
better under every condition. Final claims require repeated VM runs, preserved
raw JSONL/profile data, controlled variables, and the analysis described in the
CP1 methodology.

## Stage 12 hardening beyond the original ten items

The completed implementation now also adds a crash-safe receiver ledger with
on-restart byte revalidation, strict no-fallback targeting, HTTP mutual TLS and
certificate-to-agent identity matching, rotating manifest keys, whole-manifest
HMAC plus a BLAKE3 Merkle root, JetStream message deduplication/AckSync/backoff
and a dead-letter subject, scheduler fairness/probation and security-versus-
transport failure classification, Prometheus-style metrics and pprof endpoints,
fuzz/crash/tamper tests, confidence intervals/Mann-Whitney U/Cliff's delta/Jain
fairness analysis, ablation and sensitivity runners, container/Ansible examples,
and reproducibility fingerprints. See `docs/stage12-hardening.md` for commands
and the evidence map.
