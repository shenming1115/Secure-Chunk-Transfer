# Native console short comparisons

The console's Comparison panel launches a bounded local process experiment and
exports its report as JSON, CSV or Markdown. It reuses the CP2 metric encoding
and descriptive statistics, with a separate `native-short-comparison/v1` schema.
The historical CP2 modes, evidence, results and denominators are unchanged.

## Three genuine modes

| Mode | Agent selection | Concurrency |
|---|---|---|
| `fixed-concurrency` | Existing security-aware score selection | Fixed global/per-file ceiling of 4 |
| `safe-network-adaptive` | The same security-aware score selection | Verified network feedback, bounded from 1 to the same ceiling of 4 |
| `round-robin-fixed` | Explicit round-robin among the same eligible Agents | Fixed global/per-file ceiling of 4 |

All modes apply the same authenticated identity, quarantine, revocation,
capacity and cryptographic evidence filters. Round-robin is an additive
selection strategy. The historical `baseline-shared` broadcast mode is not
round-robin; `verification-driven-fixed` refers to fixed security thresholds,
not fixed Agent assignment or this fixed concurrency window.

Each attempt starts actual local NATS, Sender, Receiver, two Agents and batch
Coordinator processes on fresh loopback ports. The isolated template uses a
v3 encrypted manifest, Merkle-root verification, Receiver key envelopes,
independent Coordinator/Agent/Receiver Ed25519 identities, provenance-v2 and
capabilities. It generates independent private experiment credentials and
never changes the active transfer's security configuration or credentials.
This template does not claim to test v4 erasure coding or VM networking.

## Bounded, repeatable inputs

A job accepts `normal`, `slow-honest` or `malicious`, a positive safe-integer
seed, and one to three repetitions. Every attempt uses the same 256 KiB source
and 8 KiB chunking: 32 chunks, two Agents with two workers each, a three-second
lease, 25 ms tick and four-attempt budget. The source generator and `input_seed`
are explicit. The fault seed is `input_seed + repetition - 1`; all three modes
within a repetition share that fault seed. Mode order rotates by repetition.

The normal template gives both honest Agents a 100 ms task delay; slow-honest
gives Agent A 300 ms and Agent B 100 ms; malicious gives Agent A a tamper rate
of one. These are synthetic local fault templates, not external network
benchmarks. Network feedback records a minimum window of one, 500 ms interval,
one-second cooldown and four-sample warm-up. The rate cap is zero, meaning
unlimited. Every mode's effective configuration has its own fingerprint.

The per-attempt deadline defaults to 20 seconds and is bounded to 5–30 seconds.
Startup and cleanup consume this budget. Timeouts remain legitimate recorded
outcomes. A single writer owns each comparison work root, and only one job may
run at a time. Cancel stops the current attempt, waits for all child processes
to exit, and preserves the remaining planned attempts as `not_started`.
After a manager crash, persisted running attempts become `interrupted`; the
experiment is not silently replayed. Historical export is read-only and does
not interrupt a live job.

## Console and CLI

Add these options to the existing authenticated loopback console command:

```powershell
--comparison-work-root <private-new-job-root> --comparison-assets <trusted-bin-directory> --comparison-project-root <project-root> --comparison-nats-server <trusted-nats-server.exe>
```

The assets directory contains current `transfer-batch.exe` and `agent.exe`.
The console's existing cookie, CSRF, origin and host protections cover starting,
cancelling and exporting comparison jobs. The browser submits only scenario,
seed and repetitions; it cannot choose an executable, path, command or secret.
Jobs run under the server's lifetime context, independently of the HTTP request.

The same implementation is available from the existing evaluation command:

```powershell
go run ./cmd/evaluate comparison-run -jobs <job-root> -project-root . -binary-directory <bin-directory> -nats-server <nats-server.exe> -scenario normal -seed 24018566 -repetitions 1 -run-timeout 20s -out-prefix <public-report-prefix>
go run ./cmd/evaluate comparison-export -jobs <job-root> -id <job-id> -format md -out <public-report.md>
```

These commands invoke no historical matrix, download, execution-policy change,
deployment or VM operation. A job's private directory retains its keys,
manifests, checkpoints, authentic audit events and process logs. New private
directories and credential files receive protected local Windows ACLs or Unix
private modes; existing directories' permissions are never silently changed.
Public report DTOs omit filesystem roots, raw events, logs, commands, secrets,
private keys, envelopes and capabilities. Persisted reports are MAC-authenticated
using a separate local private reporting key.

## Reading a report

Every planned attempt has a row, including failures, timeouts, cancellation,
interruption and attempts that never started. Completion requires an actual
final target hash, independent Receiver Ed25519 batch attestation and validated
audit chain/MAC. Metric distributions reuse the existing mean, median, sample
standard deviation and percentile implementation. Each metric carries measured,
unavailable and all-planned denominators. Missing measurements are `N/A`, never
zero, and partial authenticated progress remains visible.

Verified plaintext bytes come from a unique authenticated Receiver bitmap, or
an explicitly historical MAC-authenticated checkpoint when live status is
unavailable. Duplicate results do not count extra bytes. Representation bytes
include encryption overhead and are not labelled plaintext goodput. Wall
duration includes cold startup/cleanup; audit duration uses authenticated event
timestamps. Throughput states its bytes and time basis. Assignment, failed
result, retry-publication and timeout counts remain separate.

Transport completion is separate from malicious-Agent exposure. Reports retain
expected/exposed malicious-Agent denominators, assignments and authenticated
security rejections. No malicious assignment is `insufficient_exposure`, not a
security pass. Even an observed authenticated rejection is bounded evidence,
not proof that every attack or policy was tested.

Reports record exact source, shared/effective configuration, executable, source
code and allowlisted environment fingerprints. Source/code/binary/environment
changes during an attempt invalidate its comparison compatibility and preserve
the failed row. A matching code hash alone does not prove that a binary was
built from an uncommitted source tree. This short experiment is descriptive;
one to three repetitions support no statistical superiority claim.

The earlier 128-block run reached 91/128 after its 65-second deadline and
continued to make progress. Its stage-timing diagnosis remains an unresolved
performance observation. Successful short jobs do not resolve or replace it,
and the historical analyzer's zero accepted-byte reading for batch events was
a mapping gap, not evidence of zero transfer.
