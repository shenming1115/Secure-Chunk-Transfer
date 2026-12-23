# Predictive scheduling, Agent identity, and erasure recovery

This document describes implemented local Go/NATS behaviour. It does not claim
benchmark improvements or VM validation.

## Explainable bounded prediction

The scheduler maintains deterministic EWMA signals for verified latency,
timeouts, retries, valid completions, recent failures, capacity saturation, and
shrinking available slots. A bounded weighted risk produces predicted
operational reliability in `[0,1]`. New Agents remain at neutral reliability
during the configured observation warm-up. Verified recovery samples decay old
risk, so temporary deprioritisation is not permanent.

Prediction is only a bounded multiplicative scheduling factor in the proposed
`dual-trust-adaptive` mode. Baseline modes may emit the same forecast telemetry
for observation, but use a neutral prediction factor so formal comparisons are
not contaminated. Security Trust,
revocation, quarantine, cooldown, capacity bounds, replica inventory, and
assignment authentication remain independent. In particular, excellent
operational prediction cannot make a quarantined Agent eligible. Assignment
audit events include every candidate's forecast inputs, risk, reliability,
warm-up state, availability, prediction factor, exclusions, and reason codes.

Configure it with `-scheduler-config config/scheduler-predictive.example.json`.
The important fields are `prediction_alpha`, `prediction_trend_alpha`,
`prediction_weight`, `prediction_minimum_observations`,
`prediction_latency_scale_ms`, and `prediction_recovery_per_success`.

For a local predictive run, add both options to the existing local Coordinator
launch (the other local Sender/Receiver/Agent/NATS commands are unchanged):

```powershell
go run ./cmd/coordinator <existing options> -mode dual-trust-adaptive -scheduler-config .\config\scheduler-predictive.example.json -event-log .\prediction-events.jsonl
```

Each `assignment` event's `metrics.causal_trace` contains the selected Agent,
every rejected candidate, component scores, forecast inputs, and reason codes.

## Ed25519 Agent identity lifecycle

`cmd/agent-keygen` creates a private key file and a version-1 public keyring.
Private files are exclusive-created with mode `0600` and are never printed. A
keyring record binds a globally unique key ID to one stable Agent ID, activation
and expiry timestamps, and status: `active`, `rotated`, `revoked`, or `expired`.
Both an active new key and a rotated old key can verify during an explicitly
overlapping validity interval. Revoked/expired keys and timestamps outside the
interval fail closed; duplicate key IDs are rejected rather than overwritten.

Domain-separated Ed25519 signatures cover:

- heartbeat/capacity reports;
- Agent results, including the Receiver receipt carried by the result;
- chunk-delivery claims presented to the Receiver.

Canonical claims bind schema version, Agent/key IDs, session and manifest
identity where applicable, chunk/attempt, timestamp, and random request ID.
Bounded concurrent replay caches reject repeated request IDs and stale/future
timestamps. Partial signature fields and signature downgrade attempts are
rejected even in compatibility mode. With `-require-agent-signatures`, unsigned
legacy heartbeats, results, and delivery claims are rejected.

This provides provenance against another Agent or an unauthorised network
publisher. It is not non-repudiation against a fully compromised Agent host: an
attacker controlling that host and private key can sign malicious requests.

## Reed-Solomon erasure profile

Manifest v4 adds `storage_profile=erasure-coded` with coding version,
`data_shards`, `parity_shards`, and bounded group size. The implementation pins
`github.com/klauspost/reedsolomon` v1.14.1 (BSD-3-Clause). A bounded plaintext
group is split into data shards and encoded before encryption. Each data/parity
shard is independently XChaCha20-Poly1305 encrypted, BLAKE3 hashed, committed to
the full-list or root-only Merkle manifest, and transferred as ciphertext.
Generation and loading enforce bounded resources: plaintext shards are below
the default 128 MiB Receiver payload ceiling and a plaintext coding group is at
most 512 MiB. Normal defaults are substantially smaller.

AEAD AAD, chunk HMAC, and Merkle leaves bind group ID, shard index/role, coding
parameters, original group/shard size, and group hash. Receiver order is:
assignment/Agent claim -> manifest HMAC/Merkle proof -> payload BLAKE3 -> AEAD
tag -> plaintext shard BLAKE3 -> durable shard file. Only verified plaintext
shards are passed to Reed-Solomon. Once any `data_shards` are available, the
Receiver reconstructs the group, verifies its BLAKE3, syncs it into the final
file, and eventually verifies the final-file BLAKE3.

The Coordinator initially requests only `data_shards` per group. When a shard
is withheld, rejected, or times out, an unused parity shard is preferred before
retrying the failed shard. A signed Receiver receipt marks the reconstructed
group satisfied without falsely describing unreceived parity as verified.
Status reports therefore distinguish `verified_chunks` from
`satisfied_chunks`. Authenticated status version 4 additionally reports each
group's `verified_shards`, `required_shards`, `total_shards`, and
`reconstructed` state, so `cmd/transfer-status` makes a 4-of-6 recovery
explicit. Durable shard files and ledger metadata allow restart and resume;
every restored shard is re-hashed before use.

Erasure mode rejects empty files. The final partial group is zero-padded only
inside coding shards and truncated to its authenticated original group size on
reconstruction. Existing v2 and v3 replicated modes remain the default and do
not use Reed-Solomon.

## Local flows

Generate an Agent identity:

```powershell
go run ./cmd/agent-keygen -agent-id agent-a -key-id agent-a-2026-01 -private-out agent-a.agent-private.key -keyring-out agent-public-keyring.local.json
```

Start Agent/Receiver/Coordinator strict identity mode by adding:

```text
Agent:       -agent-key-file agent-a.agent-private.key -agent-key-id agent-a-2026-01
Receiver:    -agent-public-keyring agent-public-keyring.local.json -require-agent-signatures
Coordinator: -agent-public-keyring agent-public-keyring.local.json -require-agent-signatures
```

Prepare a 4+2 root-only encrypted erasure manifest:

```powershell
go run ./cmd/coordinator -file sample.bin -secret-file .\transfer.secret -manifest-version 4 -storage-profile erasure-coded -erasure-data-shards 4 -erasure-parity-shards 2 -verification-mode merkle-root -data-key-file .\transfer.session.key -generate-data-key -manifest-out transfer-manifest.json -prepare-only
```

Sender and Receiver use the same v4 manifest/data-key flags as v3 encrypted
mode. Run the normal Agent and Coordinator commands; progress is available from
`cmd/transfer-status`. To demonstrate revocation, change the applicable public
record to `revoked`, restart the trusted verifier process to reload the keyring,
and observe signed messages from that key fail with an auditable identity
rejection. To rotate, add a new active record with a different key ID and leave
the old record `rotated` only until its short overlap expiry.
