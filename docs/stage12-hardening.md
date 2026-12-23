# Stage 12 Reliability, Security, and Evaluation Hardening

## Receiver crash consistency

The receiver writes an atomic ledger beside the reconstructed file by default.
It records completed chunk metadata, used nonces, and final verification state.
On restart, every ledger entry is checked against the authenticated manifest and
the actual bytes are rehashed before the chunk is restored. A mismatch prevents
startup. Use `-ledger` to choose a protected path.

## Strong identity

Proposal modes default to `-strict-targeting=true`; work remains pending when no
eligible authenticated heartbeat exists. Coordinator assignment HMACs bind the
target agent. For VM experiments, enable HTTPS on sender/receiver, enable
`-require-client-cert`, and give each agent a certificate whose CN or DNS SAN is
its exact agent ID. Agents use `-http-ca`, `-http-cert`, and `-http-key`.

NATS clients accept credentials files, enabling operator JWT/NKey deployments.
The static ACL and operator-mode templates are in `config/`. Static passwords are
only a local-lab fallback.

## JetStream delivery

Tasks and results use deterministic `Nats-Msg-Id` values, a ten-minute duplicate
window, durable explicit consumers, `AckSync`, bounded deliveries, exponential
backoff, delayed NAK, and `transfer.dlq` for permanent poison messages.

## Scheduler stability

Security failures and transport failures are tracked separately. Only
authenticated integrity/metadata/receipt failures can quarantine an agent.
Expired quarantine uses a lower release threshold and limited probation. Agent
selection adds fairness, capacity, availability, EWMA performance, reliability,
and exploration. Every assignment JSONL event contains the complete score inputs.
Coordinator event logs are also hash-chained and HMAC-authenticated with the
transfer secret. Offline analysis can require both the chain and MAC, preventing
a modified or fully rewritten log from being treated as experiment evidence.

## Manifest and key rotation

Format version 2 manifests contain a key ID, digest algorithm, BLAKE3 Merkle root,
and whole-manifest HMAC. `-key-id` identifies newly generated manifests. Receiver
`-keyring` accepts a JSON map from key IDs to protected secret files, allowing old
and new sessions to overlap during rotation. Manifest loading enforces file-size,
chunk-count, ordering, contiguity, and topology limits. Manifest saves use a
private temporary file, flush it before replacement, and replace the requested
path only after the complete JSON document is durable.

## Profiling and observability

All components accept `-debug-listen`. The isolated diagnostics listener exposes
`/metrics`, `/healthz`, and Go `/debug/pprof/` profiles. Use
`scripts/capture-profile.ps1`; representative CPU profiles can be supplied to
`scripts/build-pgo.ps1`.

## Evaluation

`analyze-study` produces median/IQR/mean/standard deviation, 95% confidence
intervals, Cliff's delta, Mann-Whitney approximate p-values, and an SVG throughput
chart. `run-ablation.ps1` removes quarantine, EWMA, exploration, and fairness one
at a time. `run-sensitivity.ps1` sweeps EWMA and quarantine settings. Full matrix
runs can scale across 2, 4, and 8 agents.

These tools create evidence; they do not replace actual repeated VM runs or make
performance claims automatically.

The receiver listener also bounds request headers and idle connections for both
HTTP and HTTPS, while streamed chunk bodies remain bounded by the configured
maximum chunk size. This adds slowloris and oversized-header protection without
changing the chunk verification path.
