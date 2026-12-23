# Secure Verification-Driven Adaptive File Transfer

The versioned local controlled-evaluation runner, metric definitions, evidence
validation classes and example CP2 scenarios are documented in
[`docs/cp2-controlled-evaluation.md`](../../docs/cp2-controlled-evaluation.md).

Capstone 2 prototype in Go.

For a reproducible local four-policy demo and independent audit verification,
see [`docs/local-capstone-demo.md`](../../docs/local-capstone-demo.md).

Current status: the CP1 methodology core is implemented, including authenticated
file-version metadata, BLAKE3 chunk and final-file verification, verification-
driven reliability profiling, temporary quarantine, selective reassignment,
five proposal comparison modes, fault injection, and structured evidence export.

The CP2 engineering extensions are also implemented: receipt attempt/agent
binding, NATS authentication/TLS/ACL options, load-aware EWMA scheduling,
configurable trust thresholds, checkpoint/resume, optional JetStream durability,
streaming bounded-concurrency transfer, JSONL evidence, a full experiment matrix,
and Linux VM/network-emulation tooling. See
`docs/cp1-to-implementation-enhancements.md` for the proposal-to-code mapping.

Stage 12 further adds receiver crash-consistent recovery, strict authenticated
targeting, agent mTLS identity, JetStream de-duplication/double ACK/backoff/DLQ,
transport-vs-security failure separation, quarantine probation and fairness,
signed Merkle manifests with key rotation, pprof/OpenMetrics diagnostics,
statistical effect testing, ablation/sensitivity runners, Docker Compose, and
Ansible deployment. See `docs/stage12-hardening.md`.

The current CP2 hardening layer adds optional XChaCha20-Poly1305 chunk
encryption, root-only domain-separated Merkle proofs, manifest-bound durable
resume ledgers/checkpoints, authenticated capacity reports, and an authenticated
status CLI. Version 2 transfers remain compatible. See
`docs/cp2-security-storage-enhancements.md` for the key model, local demo, and
security boundaries.

The next CP2 layer adds explainable EWMA operational forecasting, versioned
Ed25519 Agent identities with rotation/revocation and strict mode, plus optional
v4 Reed-Solomon erasure-coded groups. See
`docs/cp2-predictive-identity-erasure.md` for compatibility, trust boundaries,
and local-only demo commands.

The production authorization layer adds Receiver-bound X25519 session-key
envelopes, atomic live trusted-key reload and revocation enforcement, scoped
short-lived Ed25519 assignment capabilities, and opt-in authenticated
failure-domain diversity. See
`docs/cp2-production-authorization-and-placement.md` for trust boundaries,
migration behavior, limitations, and local demo flows.

The proposal comparison modes are:

- `verification-driven`: performance, verification evidence, reliability, availability,
  avoid lists, and temporary quarantine all influence targeted assignments.
- `performance-only`: targeted scheduling uses response time and availability, but
  verification failures do not change agent reliability or future allocation.
- `verification-only`: verification failures update reliability, avoidance, and
  quarantine, while response-time performance is excluded from ranking.
- `verification-driven-fixed`: the same verification-driven policy with a fixed
  quarantine threshold, used as the threshold-control baseline.
- `dual-trust-adaptive`: the full proposed policy with separate security trust,
  operational reliability, adaptive thresholds, shared-network awareness,
  on/off-pattern detection, and probation recovery.

The legacy names `adaptive-targeted` and `baseline-shared` remain available for
older Stage 8 result sets.

Run the complete CP2 matrix (large: plan disk/time capacity first):

```powershell
.\scripts\run-stage5-live-windows.ps1 -FullMatrix -Mode proposal-all -AgentCounts 2,4,8 -JetStream
```

Use smaller custom dimensions while developing:

```powershell
.\scripts\run-stage5-live-windows.ps1 -Matrix -Scenarios normal,tamper,replay -FileSizesMB 4,16 -ChunkSizesKB 64,256 -Repeat 3
```

Each run writes `events.jsonl`, `analysis.json`, a coordinator checkpoint, logs,
hash evidence, and the existing CSV/Markdown summaries. Re-analyze an event log:

```powershell
.\dist\windows\analyze.exe -events .\results\stage5-live\<run>\events.jsonl -out .\analysis.json
```

Coordinator events are hash-chained and HMAC-authenticated with the transfer
secret for auditability. Use `-require-event-chain -audit-secret-file <secret>`
`-require-audit-mac` when analysis must fail closed on missing or modified
events.

Aggregate repeated runs with median, IQR, mean, and standard deviation:

```powershell
.\scripts\analyze-results.ps1
```

Run the formal four-policy repeated matrix (20 runs by default) with fixed
scenario variables and per-run seed/config fingerprints:

```powershell
.\scripts\run-formal-matrix.ps1 -Repeat 20
```

Run the focused research ablation set and honest-agent false-positive report:

```powershell
.\scripts\run-core-ablation.ps1 -Repeat 20
.\scripts\analyze-honest-fp.ps1
.\scripts\run-honest-fp-experiment.ps1 -Repeat 20
.\scripts\generate-final-statistics.ps1 -ExperimentPrefix <experiment-id> -OutDirectory <output>
```

Additional reproducibility and assurance helpers:

```powershell
.\scripts\run-crash-point-matrix.ps1
.\scripts\run-scaling-matrix.ps1 -Repeat 5 -AgentCounts 2,4,8
.\scripts\run-chunk-sensitivity.ps1 -Repeat 5 -ChunkSizesKB 64,256,1024,4096
.\scripts\package-evidence.ps1 -InputDirectory .\results\formal-matrix\<matrix-id>
```

Run the complete local multi-process distributed-node emulation without
opening multiple terminals. Each component gets an isolated process, port,
identity, state directory, ledger/checkpoint, fault profile, and log. The
runner is scripts/run-local-multiprocess-emulation.ps1 and accepts
AgentCounts, Scenarios, Repeat, Seed, and TimeoutSeconds parameters.

This is explicitly local multi-process distributed-node emulation, not
VM-to-VM deployment. Package several completed roots (including failed runs)
with scripts/package-local-emulation-evidence.ps1, which also records runtime
metadata and performs a secret scan.

The repository also contains Go fuzz targets for manifest, crypto, and receiver
parsers plus CI jobs for unit tests, vet, builds, fuzz smoke tests, and PowerShell
configuration/script parsing. Cross-VM execution remains a separate deployment
validation item and is deliberately not represented as local-run evidence.

Implemented in Stage 1:

- Go module structure
- Protocol message types for chunk tasks and results
- Manifest generation from a source file
- Per-chunk BLAKE3 hashes
- Final file BLAKE3 hash
- HMAC-SHA256 signing and verification for authenticated chunk metadata
- Unit tests for manifest generation, BLAKE3 verification, and HMAC verification

Later stages will add final file hash validation and presentation/demo materials.

## Stage 4 Manual End-to-End Test

Run each long-running service in its own PowerShell window from the project root.

Start NATS:

```powershell
docker run --rm --name nats-dev -p 4222:4222 -p 8222:8222 nats -js -m 8222
```

Optional helper:

```powershell
.\scripts\start-nats-docker.ps1
```

Create a sample file:

```powershell
python -c "import os; open('sample.bin','wb').write(os.urandom(50*1024*1024))"
```

Optional helper:

```powershell
.\scripts\create-sample.ps1 -Path sample.bin -SizeMB 50
```

Prepare the trusted manifest once. The receiver and coordinator must use the
same manifest because it contains the authenticated nonces and HMAC signatures.
Use the same `-secret` for manifest generation, receiver startup, and
coordinator execution:

```powershell
go run ./cmd/coordinator -file sample.bin -file-version v1 -secret dev-secret -chunk-size 1048576 -manifest-out transfer-manifest.json -prepare-only
```

Start the sender:

```powershell
go run ./cmd/sender -file sample.bin -listen :9000
```

Start the receiver with the prepared manifest:

```powershell
go run ./cmd/receiver -out received.bin -listen :9001 -secret dev-secret -manifest transfer-manifest.json
```

Start one or more agents:

```powershell
go run ./cmd/agent -id agent-a
go run ./cmd/agent -id agent-b
```

Publish tasks and wait for terminal results:

```powershell
go run ./cmd/coordinator -manifest transfer-manifest.json -sender http://localhost:9000 -receiver http://localhost:9001 -secret dev-secret -timeout 5s -max-attempts 3 -tick 500ms -mode verification-driven
```

Verify the received bytes match the source:

```powershell
Get-FileHash sample.bin -Algorithm SHA256
Get-FileHash received.bin -Algorithm SHA256
```

Optional helper:

```powershell
.\scripts\verify-hash.ps1 -Source sample.bin -Received received.bin
```

The receiver also exposes `GET /status?session_id=<id>`. The coordinator checks
this endpoint before declaring success and requires the receiver's reconstructed
file BLAKE3 digest to match the manifest's trusted final digest.

Cleanup generated local files and the Docker NATS container:

```powershell
Remove-Item -Force sample.bin, received.bin, transfer-manifest.json -ErrorAction SilentlyContinue
docker stop nats-dev
```

Optional helper:

```powershell
.\scripts\clean-generated.ps1
```

Stage 4 uses NATS subjects `transfer.task` and `transfer.result`, with agents
subscribing in the `replica-agents` queue group. The coordinator marks a chunk
completed only when an agent forwards a receiver-signed receipt proving that the
receiver returned `accepted`.

Timeout/retry behavior:

- `-timeout` controls the lease duration for each published task attempt.
- `-max-attempts` controls how many attempts a chunk can receive before it is
  permanently failed.
- `-tick` controls how often the coordinator scheduler checks for pending or
  expired work.

Reassignment under NATS queue groups means a timed-out, rejected, or failed
chunk is republished to `transfer.task`; any available agent in the
`replica-agents` queue group may receive the next attempt. Stage 4 tracks
per-agent assigned, completed, rejected, failed, timeout, stale-result, average
duration, and suspicious summary metrics. Suspicious agents are reported in the
summary, but Stage 4 does not exclude them from receiving work because NATS queue
groups do not provide direct per-agent routing in this prototype.

Stage 5 adds a cooperative `avoid_agents` task hint for retries: when an agent
causes a receiver rejection, invalid receipt, failed result, or attributable
timeout, later attempts for that chunk ask that agent to hand the task back to
the NATS queue. This prevents one bad test agent from consuming the whole retry
budget while a healthy agent is available. The receiver receipt check remains
the security boundary; the hint is scheduling guidance, not trust.

Receiver-authenticated receipts still protect terminal states: forged agent
claims cannot complete or reject a chunk unless the coordinator verifies the
receiver HMAC receipt against the trusted manifest and the current attempt.

### Stage 7: Coordinator-enforced targeted scheduling

Agents now register with the coordinator by publishing periodic heartbeat
messages on:

```text
transfer.agent.heartbeat
```

Each heartbeat includes the agent ID, timestamp, status, and simple capabilities.
The coordinator keeps an in-memory registry with last-seen time plus the same
per-agent reliability, suspicious, quarantined, and summary metrics used in
earlier stages.

Agents subscribe to their own targeted task subject:

```text
transfer.task.<agent_id>
```

Agent IDs are sanitized before being used in a NATS subject. Agents also keep
the old shared queue subscription on `transfer.task` / `replica-agents` as a
compatibility fallback.

For each due chunk, the coordinator chooses a target agent that is:

- registered and recently alive;
- not listed in that chunk's `avoid_agents`;
- not quarantined;
- lower penalty / more reliable when multiple agents are available.

If a chunk is rejected, times out with attribution, returns an invalid receipt,
or otherwise fails, the scheduler updates that agent's reliability profile,
adds it to the chunk's `avoid_agents`, requeues the chunk, and targets a
different eligible healthy agent when one is available. Coordinator logs include
assignment decisions such as:

```text
ASSIGN chunk=4 attempt=2 target=normal-agent subject=transfer.task.normal-agent avoid=[evil-agent] reason=healthy_registered_avoiding_prior_failure
QUARANTINE agent=evil-agent reason=reliability_penalty penalty=6
```

Receiver verification remains the final security boundary. Targeted scheduling
improves recovery and efficiency, but chunks are still accepted only when the
receiver verifies manifest metadata, HMAC, nonce/replay rules, BLAKE3 hash, and
the coordinator verifies the receiver-signed receipt.

Limitation: unless NATS authentication and authorization are added, this
prototype demonstrates targeted scheduling behavior but does not claim to
prevent a malicious process from subscribing to another agent's subject.

### Stage 8: Benchmark and baseline comparison

The live runner supports the proposal's three scheduling modes for local
benchmark comparison: `verification-driven`, `performance-only`, and
`verification-only`. Use `-Mode proposal-all` to run all three under the same
scenario. The older `adaptive-targeted`, `baseline-shared`, and `both` options
remain available for compatibility with earlier evidence sets.

Run one scenario in one mode:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -Scenario normal -Mode verification-driven -SkipBuild -TimeoutSeconds 120
powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -Scenario normal -Mode performance-only -SkipBuild -TimeoutSeconds 120
```

Run all three proposal modes for the same scenario:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -Scenario tamper -Mode proposal-all -SkipBuild -TimeoutSeconds 120
```

For direct comparison evidence, prefer `-Mode proposal-all -Repeat N` so the
latest benchmark summary contains all proposal modes from the same command:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -Scenario tamper -Mode proposal-all -Repeat 3 -SkipBuild -TimeoutSeconds 120
```

Run repeated benchmark samples:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -Scenario tamper -Mode adaptive-targeted -Repeat 3 -SkipBuild -TimeoutSeconds 120

powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -Scenario tamper -Mode baseline-shared -Repeat 3 -SkipBuild -TimeoutSeconds 120
```

Repeated runs write:

```text
results/stage5-live/benchmark-summary.csv
results/stage5-live/benchmark-history.csv
results/stage5-live/benchmark-summary.md
```

`benchmark-summary.csv` is the latest benchmark command summary. It is replaced
by the next benchmark command so the current comparison stays clean.

`benchmark-history.csv` appends every benchmark command and preserves previous
runs. Each row includes a timestamp-based `benchmark_id`, such as
`20260629-133000-tamper-both-repeat3`, so rows can be traced back to the command
that produced them.

Benchmark rows include benchmark ID, scenario, mode, run index, result,
duration, completion gates, chunk counts, stale results, timeouts, requeues,
verification failures, invalid receipts, targeted assignments, avoided
assignments, quarantine events, reassignment-after-failure count,
suspicious/quarantined agents, log folder, and notes.

The Markdown report includes the benchmark ID, groups runs by scenario and mode,
and reports pass count, fail count, average duration, average requeues, average
timeouts, average targeted assignments, average avoided assignments, average
quarantine events, and average reassignments after failure. Similar baseline and
adaptive results are valid experimental outcomes and should be reported
honestly.

Limitation: this is local prototype benchmarking on one Windows machine. It is
useful for reproducible CP2 evidence, but it is not a substitute for a larger
distributed deployment benchmark.

### Stage 9: Experiment matrix runner

The live runner can run a multi-scenario experiment matrix across both
scheduling modes:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -Matrix -Repeat 3 -SkipBuild -TimeoutSeconds 150
```

By default, `-Matrix` runs these fault scenarios:

```text
tamper
forge
slow
stale
replay
```

It compares all three proposal modes:

```text
verification-driven
performance-only
verification-only
```

If `-Repeat` is omitted for a matrix run, the runner defaults to `3` trials per
scenario/mode pair. Normal is excluded from the default matrix because it is
mainly a sanity check rather than a fault-recovery experiment.

Optional custom scenario list:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -Matrix -Scenarios tamper,slow,stale -Repeat 5 -SkipBuild -TimeoutSeconds 150
```

Matrix runs write:

```text
results/stage5-live/matrix-summary.csv
results/stage5-live/matrix-history.csv
results/stage5-live/matrix-summary.md
```

`matrix-summary.csv` contains the latest matrix command. `matrix-history.csv`
appends matrix rows over time. Each row includes a `matrix_id`, scenario, mode,
run index, result, strict PASS gates, chunk counts, timeouts, requeues,
verification failures, invalid receipts, targeted assignments, avoided
assignments, quarantine events, reassignment-after-failure count,
suspicious/quarantined agents, log folder, and notes.

`matrix-summary.md` aggregates by scenario and mode. Use pass rate to compare
recovery reliability, requeues to measure repeated reassignment, timeouts to
spot lease recovery behavior, targeted assignments to confirm coordinator
targeting, avoided assignments to confirm bad-agent avoidance, quarantine events
to show reliability penalties taking effect, and reassigned-after-failure to
measure recovery after a detected bad attempt.

Interpret results carefully. If `verification-driven` has a higher pass count,
it improved recovery reliability for that scenario in the local run. If it has
fewer repeated requests than `performance-only` or `verification-only`, the
combined feedback loop helped selective recovery. If it is slower but more
reliable, report that as a speed/recovery trade-off. If results are similar,
say the local test did not show a major difference.

Limitation: this is a local prototype experiment. Repeat later with larger
files and VM-to-VM environments before making stronger performance claims.

### Stage 10: Large-file smoke testing and throughput metrics

The live runner supports configurable sample size and chunk size:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -Scenario normal -Mode adaptive-targeted -FileSizeMB 16 -ChunkSizeKB 256 -SkipBuild -TimeoutSeconds 180

powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -Scenario normal -Mode adaptive-targeted -FileSizeMB 64 -ChunkSizeKB 256 -SkipBuild -TimeoutSeconds 240
```

Defaults preserve the earlier live-test behavior:

```text
FileSizeMB = 4
ChunkSizeKB = 256
```

The runner generates deterministic local binary sample files. No external files
are downloaded, and the final SHA256 comparison still validates that
`received.bin` matches `sample.bin`.

Every evidence export now includes:

```text
file_size_bytes
file_size_mb
chunk_size_bytes
chunk_size_kb
chunk_count
throughput_mbps
```

Throughput is calculated as:

```text
(file_size_bytes * 8) / duration_seconds / 1,000,000
```

These metrics appear in `summary.txt`, `result.json`, `latest-summary.csv`,
`experiment-summary.md`, benchmark CSV/Markdown/history files, and matrix
CSV/Markdown/history files.

Optional large-file smoke mode:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -LargeSmoke -SkipBuild -TimeoutSeconds 240
```

`-LargeSmoke` runs:

```text
scenario = normal
mode = adaptive-targeted
file sizes = 16 MB, 64 MB
chunk size = 256 KB
repeat = 1
```

and writes:

```text
results/stage5-live/large-smoke-summary.csv
results/stage5-live/large-smoke-summary.md
```

Limitations: local Windows smoke throughput is useful scalability evidence for
the prototype, but it is not final VM-to-VM performance evidence. Repeat with
larger files and distributed hosts before making strong performance claims.

### Stage 11: VM-to-VM deployment readiness

Deployment profile example:

```text
config/deployment.example.json
```

The live runner can load this profile:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -Config .\config\deployment.example.json -Scenario normal -FileSizeMB 16 -SkipBuild
```

CLI parameters override config values. The example config uses only
`dev-secret`; do not commit real secrets.

Run preflight checks before local or VM experiments:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\preflight-windows.ps1
```

The preflight script checks that the current directory looks like the project
root, built binaries exist, `nats-server` is on PATH, common local ports are
available, the deployment config exists and parses, and the results directory can
be created. It does not start long-running services.

VM deployment guidance is in:

```text
docs/vm-deployment-runbook.md
```

Every live runner result folder now includes:

```text
experiment-profile.json
```

The profile records scenario, mode, file size, chunk size, chunk count, NATS URL,
receiver listen/address information, scheduling mode, timestamp, and a stage
label. Secrets are redacted.

Limitation: Stage 11 is deployment readiness, not final VM performance
validation. Repeat experiments with larger files, multiple VMs, and controlled
network conditions before making strong performance claims.

## Fault Injection Tests

Fault injection is implemented only on agents. Default agent behavior remains
normal when no fault flags are passed.

## Stage 5 Live Test Runner on Windows

The live runner starts NATS, sender, receiver, agents, and coordinator from one
PowerShell terminal, captures logs, waits for the scenario to finish, writes a
summary, and cleans up the processes it started. It uses the built binaries under
`dist/windows/`.

Build binaries first:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build-windows.ps1
```

Run one scenario:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -Scenario normal
powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -Scenario tamper
powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -Scenario forge
```

Run every Stage 5 scenario sequentially:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -Scenario all
```

Logs are written under:

```text
results/stage5-live/<timestamp>-<scenario>/
```

Common files include `nats.log`, `receiver.log`, `coordinator.log`,
`agent-good.log`, `agent-faulty.log`, and `summary.txt`. Some Go process logs
are written to matching `.err.log` files because Go's standard logger writes to
stderr.

### Stage 6: Experiment evidence export

Each Stage 5 live scenario also writes structured experiment evidence for report
writing:

```text
results/stage5-live/<timestamp>-<scenario>/summary.txt
results/stage5-live/<timestamp>-<scenario>/result.json
```

`summary.txt` is the human-readable run note. It includes the classification,
evidence gates, coordinator metrics, security evidence, suspicious/quarantined
agents, agent summaries, and the important logs to inspect.

`result.json` is the machine-readable evidence record. It includes scenario,
result, timestamps, duration, log folder, summary/hash/evidence gates, chunk
counts, stale results, timeouts, unattributed timeouts, requeues, verification
failures, invalid receipts, forged-completion prevention, replay
detection/prevention, suspicious agents, quarantined agents, manual-check state,
targeted assignments, avoided assignments, quarantine events, reassignment after
failure, and notes.

When running all scenarios:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-stage5-live-windows.ps1 -Scenario all
```

the runner also writes:

```text
results/stage5-live/latest-summary.csv
results/stage5-live/experiment-summary.md
```

The console table and aggregate files report:

```text
Scenario | Result | CompletedAll | FailedZero | HashMatch | Evidence | Log Folder
```

A scenario is marked `PASS` only when the coordinator summary is found,
`completed == total`, `failed == 0`, the final SHA256 hashes match, and the
scenario-specific evidence is detected in real coordinator/receiver/agent logs.
If evidence cannot be confidently detected, the result is `MANUAL_CHECK` so the
logs can be reviewed directly.

Result meanings:

- `PASS`: the script found the expected security behavior, the coordinator
  summary reports `completed == total` and `failed == 0`, and the final SHA256
  hash of `received.bin` matches `sample.bin`.
- `FAIL`: the coordinator timed out, exited badly, hashes mismatched, any chunks
  remained failed, or expected evidence was absent.
- `MANUAL_CHECK`: the run finished, but logs need human inspection because the
  script could not confidently classify the scenario.

Required local dependency: `nats-server` must be available on PATH. The runner
does not use Docker because it needs to start and stop NATS as a background
process without opening extra windows.

A. Slow agent timeout/requeue:

```powershell
.\dist\windows\agent.exe -id slow-agent -slow 8s
.\dist\windows\agent.exe -id normal-agent
.\dist\windows\coordinator.exe -file sample.bin -sender http://localhost:9000 -receiver http://localhost:9001 -secret dev-secret -chunk-size 1048576 -manifest transfer-manifest.json -timeout 2s -max-attempts 3 -tick 500ms
```

Expected: `slow-agent` may timeout, chunks requeue, `normal-agent` completes
them, and late old-attempt results are ignored as stale.

B. Tamper rejection:

```powershell
.\dist\windows\agent.exe -id evil-agent -tamper-rate 1.0
.\dist\windows\agent.exe -id normal-agent
```

Expected: the receiver rejects tampered chunks with `hash_mismatch`, the
coordinator does not complete rejected chunks without an accepted receiver
receipt, and chunks retry/requeue until a normal agent completes them or
`-max-attempts` is reached.

C. Drop/no result:

```powershell
.\dist\windows\agent.exe -id drop-agent -drop-rate 1.0
.\dist\windows\agent.exe -id normal-agent
```

Expected: dropped tasks produce no result, coordinator leases timeout, and the
chunk is requeued for another agent.

D. Forged completion:

```powershell
.\dist\windows\agent.exe -id forged-agent -forge-completed-rate 1.0
.\dist\windows\agent.exe -id normal-agent
```

Expected: forged completed results are rejected due to missing receiver receipt,
the forged agent accumulates failed/suspicious stats, and a normal agent can
complete valid chunks.

E. Stale delayed result:

```powershell
.\dist\windows\agent.exe -id stale-agent -stale-delay 8s
.\dist\windows\agent.exe -id normal-agent
```

Expected: the coordinator may timeout and requeue the first attempt; late
old-attempt results are ignored as stale and a newer valid attempt wins.

F. Replay-style invalid upload:

```powershell
.\dist\windows\agent.exe -id replay-agent -replay-rate 1.0
.\dist\windows\agent.exe -id normal-agent
```

Expected: once the replay agent has a previous upload available, it may reuse old
metadata/data for a different task. The receiver or coordinator rejects the
replay due to replayed nonce, receipt mismatch, or attempt/manifest mismatch.

## Build and Package

Build Windows executables:

```powershell
.\scripts\build-windows.ps1
```

If PowerShell blocks local scripts, run the same script with a process-scoped
execution-policy bypass:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build-windows.ps1
```

The build outputs are:

```text
dist/windows/sender.exe
dist/windows/receiver.exe
dist/windows/agent.exe
dist/windows/coordinator.exe
```

Optional Linux cross-compile from PowerShell:

```powershell
.\scripts\build-linux.ps1
```

The Linux outputs are written to `dist/linux/`.

Built-binary local run:

```powershell
docker run --rm --name nats-dev -p 4222:4222 -p 8222:8222 nats -js -m 8222
python -c "import os; open('sample.bin','wb').write(os.urandom(50*1024*1024))"
.\dist\windows\coordinator.exe -file sample.bin -secret dev-secret -chunk-size 1048576 -manifest-out transfer-manifest.json -prepare-only
.\dist\windows\sender.exe -file sample.bin -listen :9000
.\dist\windows\receiver.exe -out received.bin -listen :9001 -secret dev-secret -manifest transfer-manifest.json
.\dist\windows\agent.exe -id agent-a
.\dist\windows\agent.exe -id agent-b
.\dist\windows\coordinator.exe -file sample.bin -manifest transfer-manifest.json -sender http://localhost:9000 -receiver http://localhost:9001 -secret dev-secret -timeout 5s -max-attempts 3 -tick 500ms
```

If you already have `nats-server` installed locally, you can start it instead of
Docker:

```powershell
nats-server -js -m 8222
```

On Windows, `receiver.exe` keeps `received.bin` open while it is running. Stop
the receiver with Ctrl+C before manually running `Get-FileHash received.bin`.

## Read-only transfer monitor

Quick start (automatically uses absolute Go cache paths):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\monitor.ps1
```

Use `-Once` for a static capture. See `docs/research-revision-20260920.md` for
current evidence authentication levels and metric-definition compatibility.

`transferctl` is an optional terminal monitor for live demonstrations and
post-run evidence inspection. It does not start transfers or issue scheduler
commands. Receiver state is accepted only after its HMAC and manifest identity
are verified; local event files must pass both hash-chain and audit-MAC
validation.

```powershell
$env:TRANSFER_SECRET = 'replace-with-the-transfer-secret'
go run ./cmd/transferctl monitor `
  --manifest transfer-manifest.json `
  --receiver https://receiver.example:9001 `
  --ca .\certs\ca.crt --cert .\certs\monitor.crt --key .\certs\monitor.key `
  --events .\results\run-001\events.jsonl `
  --checkpoint .\results\run-001\coordinator-checkpoint.json `
  --evidence .\results\run-001 `
  --refresh-interval 2s --event-buffer 250
```

Use `1`–`5` for Overview, Agents, Events, Scheduler, and Evidence; arrow keys or
`j`/`k` move selection, `/` filters, `r` refreshes, `h` opens help, and `q`
quits. Use `--no-color` for plain terminals. A machine-readable fallback is:

```powershell
go run ./cmd/transferctl status --json --manifest transfer-manifest.json --events .\results\run-001\events.jsonl --checkpoint .\results\run-001\coordinator-checkpoint.json
```

For a static demo capture without changing any transfer state:

```powershell
go run ./cmd/transferctl monitor --offline --once --events .\results\run-001\events.jsonl --checkpoint .\results\run-001\coordinator-checkpoint.json --evidence .\results\run-001 | Out-File -Encoding utf8 transfer-monitor.txt
```

Full operating and security-boundary notes are in
[`docs/transferctl-monitor.md`](../../docs/transferctl-monitor.md).

## Two-VM Deployment Notes

Example layout:

```text
VM1 = 10.0.0.10
VM2 = 10.0.0.20
```

VM1:

- runs NATS
- runs sender
- runs coordinator
- may run `agent-a`

VM2:

- runs receiver
- may run `agent-b`

Agent on VM2 connecting to NATS on VM1:

```powershell
.\agent.exe -id agent-b -nats nats://10.0.0.10:4222
```

Coordinator on VM1 targeting sender on VM1 and receiver on VM2:

```powershell
.\coordinator.exe -file sample.bin -sender http://10.0.0.10:9000 -receiver http://10.0.0.20:9001 -nats nats://10.0.0.10:4222 -secret dev-secret -chunk-size 1048576 -manifest transfer-manifest.json -timeout 5s -max-attempts 3 -tick 500ms
```

## Troubleshooting

- `docker` is not recognized: install Docker Desktop, start it once, then open a
  new PowerShell or VS Code terminal so PATH refreshes.
- NATS port `4222` is already in use: stop the existing broker with
  `docker stop nats-dev`, or change the NATS port and pass the matching `-nats`
  URL to coordinator and agents.
- Receiver rejects chunks due to wrong manifest: regenerate
  `transfer-manifest.json`, restart the receiver with that file, and run the
  coordinator with the same file. Do not generate a fresh manifest for only one
  side.
- Receiver rejects chunks due to wrong secret: use the same `-secret` when
  generating the manifest, starting the receiver, and running the coordinator.
- Coordinator reports invalid or missing receipt: make sure agents are running
  the current code and are uploading to the Stage 4 receiver URL shown in the
  task. Restart agents after rebuilding or changing branches.
- SHA256 hash mismatch between `sample.bin` and `received.bin`: delete
  `received.bin`, restart receiver with the correct manifest and secret, then
  rerun the coordinator. A stale output file from a previous manifest can confuse
  manual checks.
- PowerShell PATH is not refreshed: close and reopen PowerShell or the VS Code
  terminal after installing Go, Docker, or Python.

Persistent Sender/Receiver recovery, atomic Receiver publication, folder batches,
and task QoS are documented in
[`docs/transfer-lifecycle-and-batch.md`](../../docs/transfer-lifecycle-and-batch.md).

Secure v3/v4 batches, the local browser console, and content-verified incremental
synchronization are documented in
[`docs/batch-security-console-sync.md`](../../docs/batch-security-console-sync.md).

Scheduling decisions and the extended local console are documented in
[`docs/native-console-round3.md`](../../docs/native-console-round3.md).
Reproducible short comparisons and report export are documented in
[`docs/native-short-comparisons.md`](../../docs/native-short-comparisons.md).
Receiver version history, rollback and point-in-time preflight are documented in
[`docs/preflight-and-history-cli.md`](../../docs/preflight-and-history-cli.md).
Verified network feedback and its measurement limits are documented in
[`docs/network-concurrency-feedback.md`](../../docs/network-concurrency-feedback.md).

Authenticated experiment replay and its historical evidence limits are documented
in [`docs/native-console-replay.md`](../../docs/native-console-replay.md).
The same-scale 128-block validation and its preserved timing evidence are documented
in [`docs/round4-same-scale-128-validation.md`](../../docs/round4-same-scale-128-validation.md).

[October 2 local stability and replay validation](../../docs/round4-validation-20261002.md)

Evidence-based stall diagnosis, with unknown root causes preserved, is documented
in [round-five diagnostics](../../docs/round5-stall-diagnostics.md).
Repeatable local delay, dropped-chunk, tamper and process-restart drills are
documented in [isolated fault drills](../../docs/round5-isolated-fault-drills.md).
Receiver transfer, temporary-storage, concurrent-write and free-space guards are
documented in [receiver quotas](../../docs/round5-receiver-quotas.md).
The one-command CP2 acceptance report, including all failed and skipped attempts
and repeated performance observations, is documented in
[round-five acceptance](../../docs/round5-acceptance.md).
