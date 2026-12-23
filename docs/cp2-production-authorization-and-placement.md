# CP2 production authorization and placement hardening

This note covers the local Go/NATS implementation only. It adds no VM workflow and makes no performance claim.

## Receiver-bound session-key envelope

The preferred encrypted-transfer workflow is Sender-generated, in-memory session keys wrapped to a stable Receiver X25519 public key. The envelope uses an ephemeral X25519 key, HKDF-SHA-256 domain separation, and XChaCha20-Poly1305 authenticated wrapping. Its authenticated metadata binds schema and algorithms, session, manifest ID and binding digest, file ID/version, Sender key ID, Receiver/key IDs, and creation/expiry. The outer manifest HMAC also authenticates the envelope digest. The Receiver authenticates the manifest and all bindings before unwrapping; the plaintext session key remains only in Sender and Receiver process memory.

`-data-key-file` remains a development compatibility path. Sender envelope generation rejects combining it with an existing manifest or data-key file, and Receiver rejects an envelope plus `-data-key-file`. Receiver keys support active/rotated overlap and explicit revoked/expired retirement. Private-key files use exclusive creation and mode `0600` and are ignored by Git. This is application-level wrapping, not an HSM/KMS substitute; process compromise, memory disclosure, and compromise of the manifest HMAC boundary remain outside its guarantee.

## Atomic trusted-key reload

Coordinator and Receiver poll configured keyring paths and parse the entire changed candidate before one atomic snapshot replacement. Strict JSON, duplicate IDs, malformed keys/times, generation downgrade/equivocation, key identity mutation, terminal-state rollback, and terminal tombstone removal are rejected while the prior snapshot remains active. Reload events contain kind, generation, digests, result, reason, and time, never raw keys.

Agent revocation prevents new scheduling and releases matching in-flight leases for reassignment. Expiry is enforced by the Coordinator owner loop without requiring a file change. Historic signed messages are evaluated at their authenticated timestamp, so a result completed before `revoked_at` is not rejected merely because it arrived later; normal timestamp/replay windows still bound delayed acceptance. Strict signature/capability booleans are immutable for the process lifetime and never fall back after reload.

## Scoped assignment capabilities

The Coordinator issues version 1 Ed25519 capabilities with a random token ID and short expiry. Scope includes issuer/key, Agent/key, session, manifest digest, storage profile, group/chunk/shard/role, deterministic assignment ID, attempt, and explicit operations. The Agent presents one token to Sender fetch, Receiver delivery, and Coordinator result publication. Each verifier consumes `token_id + operation` once, so the same assignment can perform its three granted operations but cannot repeat a completed operation or escalate to the ungranted `store` operation.

Strict mode requires authenticated Agent identities and targeted scheduling. Capabilities contain no file data or session keys. They are signed bearer capabilities, not proof-of-possession tokens: TLS/mTLS is still required in a hostile network to prevent token theft during transit. A lost response can consume that operation; lease retry deliberately creates a new attempt and token.

## Trusted failure-domain diversity

Diversity is opt-in through scheduler config and an administrator-authenticated inventory. A dedicated `-agent-inventory-secret-file` is preferred; the transfer secret is retained as a compatibility fallback. Agent self-reported zones are ignored. Only security-eligible, non-revoked, non-quarantined Agents enter placement; diversity is applied before score/capacity selection among those eligible candidates. Decision traces include placement cohort, requested and candidate domains, selected domains, per-domain limit, degraded status, relaxation, and final reason.

For `k+m` erasure cohorts, the automatic maximum is `m` shards per failure domain, so losing one domain does not remove more than the parity budget. A 4+2 layout therefore defaults to at most two placed shards per domain and needs three eligible domains for a non-degraded six-shard placement. If constraints cannot be met, controlled relaxation is allowed only when configured and is explicitly marked degraded. With relaxation disabled, scheduling waits. This protects against the stated single-domain-loss assumption only; correlated multi-domain failure and false administrator inventory are outside the guarantee.

The replicated compatibility profile groups consecutive placements by `diversity_replica_set_size` to spread the existing placement workload. It does not silently manufacture extra logical replicas; replication factor remains an application/deployment policy. When diversity is disabled, the pre-existing scheduler path and reason codes remain unchanged.

## Local demo outline

1. Generate Receiver keys: `go run ./cmd/receiver-keygen -receiver-id receiver-a -key-id rx-1 -public-out receiver-public.json -private-out receiver-private.receiver-private-keyring.json`.
2. Generate an envelope manifest and start Sender using `-receiver-public-keyring`, `-receiver-id`, `-receiver-key-id`, `-secret-file`, and `-require-capabilities` plus issuer/Agent public keyrings.
3. Start Receiver with the same manifest, `-receiver-private-keyring`, `-receiver-id`, `-require-key-envelope`, strict Agent signatures, and strict capabilities.
4. Generate Coordinator and Agent Ed25519 files with `cmd/agent-keygen` (use `-agent-id coordinator` for the issuer). Start Coordinator with its private key, issuer public keyring, Agent public keyring, `-require-capabilities`, and a targeted mode.
5. For live revocation, atomically replace the Agent keyring file with a higher-generation, fully valid snapshot containing `revoked_at`; the audit event shows released assignments.
6. Sign inventory locally: `go run ./cmd/inventory-sign -in config/agent-inventory.unsigned.example.json -out agent-inventory.json -secret-file secret.txt`, enable the diversity fields in scheduler config, then pass `-agent-inventory agent-inventory.json`.

Migration is explicit: old manifests and unsigned local tests continue when strict envelope/signature/capability/diversity flags are off. Production mode enables all strict flags together. Scheduler checkpoint schema v4 records placement metadata while readers continue to accept v1-v3; in-progress leases are reset on resume. Checkpoints and Receiver ledgers never serialize the in-memory session key, capability issuer private key, or Receiver private key.
