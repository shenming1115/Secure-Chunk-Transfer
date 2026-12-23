# Read-only `transferctl` monitor

## Purpose and scope

`transferctl monitor` is a focused TUI for observing the secure chunk-transfer
mechanism during a live demo or replaying local experiment artefacts. It has no
mutation endpoint, NATS publisher, scheduler pointer, or transfer-control
command. The monitor deserializes checkpoint state into its own memory and
renders immutable snapshot copies.

The five views expose only research-relevant state:

1. **Overview** — connection/source health, lifecycle, verified progress, final
   verification, policy, verification/storage mode, encryption, shared-network
   state, and chunk-state counts.
2. **Agents** — scheduler state, separate security and operational trust,
   performance, capacity/load, and authenticated/revoked key status.
3. **Events** — bounded validated audit events categorized as security,
   reliability, scheduling, or recovery, with local filtering and safe details.
4. **Scheduler** — the latest replayable causal decision, candidate eligibility,
   exclusions, trust components, fairness/exploration inputs, prediction factor,
   final score, selected agent, and diversity relaxation.
5. **Evidence** — authenticated event MACs when the audit key is supplied,
   integrity-only bundles, legacy/incomplete results, and invalid records.

## Trust and failure semantics

- Live receiver status must have a valid status HMAC, session ID, and manifest
  identity digest. An HTTP 200 response alone is never trusted.
- Every displayed audit event comes from a prefix whose `previous_event_hash`,
  computed event hash, and audit MAC all validate. A broken file is rejected as
  a source rather than partially displayed.
- Checkpoints are checked against the supplied manifest identity when a
  manifest is configured. The monitor never calls `LoadCheckpoint`, because
  that recovery function intentionally normalizes runtime state; it uses a
  private read-only decoder instead. New version 5 checkpoints carry a MAC;
  the monitor verifies it when the trusted key is supplied. Older checkpoints
  remain visible as explicitly unauthenticated local snapshots.
- Evidence uses the same validator and classifier as the controlled-evaluation
  pipeline. Legacy results are labelled incomplete rather than presented as
  fully verified.
- A currently successful source is `connected`. A source that fails after a
  previous successful read is `stale` for `--stale-after`; afterward it is
  `disconnected`. Last observed data can remain visible while its source
  health stays explicit.

The Overview's audit span and audit rate use the first and last authenticated
event timestamps. They differ from the launcher wall-clock duration and its
throughput; compare modes using one timing definition consistently.

The audit record remains tamper-evident, not absolutely immutable. Verification
assumes the audit MAC key and trusted verification boundary are not compromised.
The monitor does not claim protection after coordinator or key compromise, and
does not change the underlying JetStream at-least-once delivery semantics.

## Data minimization

The view model never contains receiver signatures, audit MACs, manifest
signatures, key envelopes, payload/ciphertext, secrets, capability tokens, or
private keys. Long session, trace, agent, and configuration digest identifiers
are shortened. Event details use an allow-list and recursive sensitive-field
removal. Do not pass a secret directly on a shared terminal command line; prefer
`--secret-file` or `TRANSFER_SECRET`.

## Commands

Live/mTLS example:

```powershell
go run ./cmd/transferctl monitor --manifest .\transfer-manifest.json --receiver https://receiver.example:9001 --secret-file .\secrets\transfer-secret.txt --ca .\certs\ca.crt --cert .\certs\monitor.crt --key .\certs\monitor.key --events .\results\run-001\events.jsonl --checkpoint .\results\run-001\coordinator-checkpoint.json --evidence .\results\run-001
```

Replay-only terminal capture:

```powershell
go run ./cmd/transferctl monitor --offline --once --secret-file .\secrets\transfer-secret.txt --events .\results\run-001\events.jsonl --checkpoint .\results\run-001\coordinator-checkpoint.json --evidence .\results\run-001 | Out-File -Encoding utf8 transfer-monitor.txt
```

JSON fallback suitable for automation:

```powershell
go run ./cmd/transferctl status --json --offline --secret-file .\secrets\transfer-secret.txt --events .\results\run-001\events.jsonl --checkpoint .\results\run-001\coordinator-checkpoint.json --evidence .\results\run-001
```

When `--events` is used, the transfer secret is required to authenticate audit
MACs. Omitted optional sources are shown as `not configured`; they are not
silently inferred from arbitrary files.
