# Preflight and Receiver history CLI

`transfer-batch` provides explicit preflight checks and opt-in Receiver history. Use the batch secret, current security keyrings, signing keys, heartbeat authentication and TLS configuration required by the intended transfer. Signed-plan validation includes current key validity and revocation checks.

## Preflight

Run against the actual services:

```text
transfer-batch preflight --state batch-state --secret-file keys/transfer.secret --sender http://127.0.0.1:9000 --receiver http://127.0.0.1:9001 --heartbeat-keyring keys/heartbeat.json
```

For secure v2/v3/v4 plans, include the security/keyring arguments used for `run`. Capability issuance requires the authorized Coordinator signing key and valid capability TTL. The immutable manifest, storage, encryption, evidence and identity policy is checked without selecting a weaker profile.

`--preflight-role coordinator` is the default. Local `sender` checks require `--source-root`; local `receiver` checks require `--dest-root`. `--preflight-observe-timeout` defaults to three seconds and must be greater than zero and at most thirty seconds. `--run-timeout 0` retains the parent context without immediately cancelling preflight.

JSON status is `ready`, `blocked` or `inconclusive`. Individual checks are `pass`, `fail`, `unknown` or `not_applicable`. **A required unknown check never produces ready.** Exit status is nonzero when required checks have not all passed. Reports contain identifiers, reason codes and byte budgets; they omit secrets, keys, absolute paths and credential-bearing URLs.

Local checks read complete source bytes against the manifest, resolve safe paths, and test actual source read access. State/destination write checks use private random probe files, sync and atomic replacement. Cleanup removes only files owned by that probe. Preflight does not delete user data, checkpoints or history. State, destination staging and history reservations are summed on a shared physical volume and checked separately on distinct volumes. Unknown volume identity or unavailable free-space readings are inconclusive.

Authenticated `POST /batch/preflight` requests and responses bind a fresh nonce, batch identity, plan digest and role. Secure Receiver responses also require the current independent Receiver signature. Older services without the endpoint remain unknown.

Fresh authenticated heartbeats establish Agent availability and compatibility. They do not establish Agent NATS permissions. Agents advertising `preflight-routing-v1` can receive a separately authenticated nonce-bound probe through the real targeted task subject and return independently bound responses on the actual result and control subjects. Signed replies bind their actual routes. No chunk is transferred, and no transfer attempts, reservations or trust are changed. Result consumers ignore probe messages before result processing. Unsupported Agents, missing authentication, missing responses or incomplete observation leave routing permissions unconfirmed. This evidence covers the fresh compatible Agents observed in that window and those routes, rather than all permissions or future Agents.

Agent probe authentication uses `--preflight-coordinator-public-keyring` for authorized Coordinator signatures or the configured per-Agent heartbeat key for legacy authentication. Evidence and task-dedup capabilities must match the intended plan/control mode; missing capability evidence is not positive compatibility proof.

HTTP peers and the broker default to loopback. `--preflight-allow-remote` explicitly permits configured remote HTTPS role endpoints with verified mutual TLS. Services require their existing HTTPS certificate/key and verified client certificates; clients require their existing mTLS identity. Redirects and insecure TLS verification are rejected. Unsupported remote-broker proof remains unknown.

Add `--require-preflight` to `run` to require all preflight checks before transfer start. Ordinary v2 `run` retains its existing behavior without this opt-in. Preflight is a point-in-time observation: normal transfer still performs current authorization, disk, content and Receiver checks.

## Receiver history

Enable history on the Receiver:

```text
transfer-batch serve-receiver --state batch-state --dest-root destination --secret-file keys/transfer.secret --history-directory receiver-history --history-key-file keys/history.management --history-receiver-id receiver-a
```

The management key is at least 32 raw trimmed bytes and must differ from the batch transfer secret. Keep this independent Receiver-level key stable across batches. Secure plans use the signed Receiver identity and reject an explicitly different history identity; legacy plans require `--history-receiver-id`. The private repository stores verified Receiver plaintext and authenticated metadata.

Defaults are five archived versions per file, 256 MiB archived bytes per file, a 1 GiB total private repository budget, and thirty days retention. Configure them with `--history-max-versions`, `--history-max-bytes`, `--history-max-total-bytes` and `--history-ttl`. The total budget conservatively includes metadata, pending and unrecognized files. Quotas and retention must be positive. History remains disabled without explicit directory/key configuration; no key is generated or inherited silently.

A live Receiver preflight uses its actual history estimator and repository state. Standalone local Receiver preflight does not open/create the repository or run GC; configured history without a live estimator remains unknown. History archive/index reservations and destination staging reservations are checked on their respective physical volumes.

List versions for an opaque task in the current authenticated batch:

```text
transfer-batch versions --state batch-state --secret-file keys/transfer.secret --receiver http://127.0.0.1:9001 --history-key-file keys/history.management --history-receiver-id receiver-a --version-task-id TASK_ID
```

Choose the archived version ID to restore, and take the expected generation/hash from the **current** record in a fresh listing:

```text
transfer-batch rollback --state batch-state --secret-file keys/transfer.secret --receiver http://127.0.0.1:9001 --history-key-file keys/history.management --history-receiver-id receiver-a --version-task-id TASK_ID --version-id ARCHIVED_VERSION_ID --expected-generation CURRENT_GENERATION --expected-current-hash CURRENT_HASH
```

Rollback binds the current authenticated batch entry, Receiver identity, relative path and expected generation/hash. It rejects active writers, stale generations, changed current content and invalid archives. Completion releases the writer lease, allowing a completed target to be rolled back. Older Receiver sessions then report superseded content and require fresh verification; this is not an Agent security fault. The CLI manages paths in the current authenticated batch, without promising unrestricted repository or expired-batch access.

History management uses independent authenticated `POST /batch/history` requests and nonce-bound responses. Console projections omit metadata MACs and management credentials.

## Validation boundary

This document describes interfaces. Runtime preflight, rollback, UI and process results are recorded separately by the validation owner. The earlier 128-block timeout observation remains unresolved until a matching new measurement is explicitly recorded; these features do not reclassify it as a pass.
